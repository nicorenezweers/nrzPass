//! Server: Anmelden, Abgleichen, Hochladen (Bitwarden-/Vaultwarden-kompatibel).

use crate::core::{lock, Account, Core};
use base64::Engine;
use nrzpass_apple_ffi::session::{write_atomic, Session};
use nrzpass_apple_ffi::shared::{self, PendingUpload, SharedTokens, SharedVault};
use nrzpass_core::api::{self, TokenResponse};
use nrzpass_core::crypto::{self, MasterKey};
use nrzpass_core::Kdf;
use serde_json::{json, Value};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

const CLIENT_VERSION: &str = "2025.1.0";

pub enum Login {
    Done,
    /// Server verlangt einen Zwei-Faktor-Code (Anbieter-Kennungen).
    TwoFactor,
}

struct Resp {
    status: u16,
    body: String,
}

impl Resp {
    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
    fn error(&self) -> String {
        api::error_message(&self.json()).unwrap_or_else(|| match self.status {
            401 => "Sitzung abgelaufen – bitte neu anmelden".into(),
            404 => "Nicht gefunden (ist das ein nrzPass- oder Vaultwarden-Server?)".into(),
            429 => "Zu viele Versuche – bitte kurz warten".into(),
            s => format!("Serverfehler ({s})"),
        })
    }
}

fn client() -> &'static reqwest::blocking::Client {
    static C: OnceLock<reqwest::blocking::Client> = OnceLock::new();
    C.get_or_init(|| {
        reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("HTTP-Client")
    })
}

fn send(method: &str, url: &str, token: Option<&str>, content_type: Option<&str>, body: Option<String>, email: Option<&str>) -> Result<Resp, String> {
    let m = reqwest::Method::from_bytes(method.as_bytes()).map_err(|e| e.to_string())?;
    let mut r = client()
        .request(m, url)
        .header("Accept", "application/json")
        .header("Device-Type", "7")
        .header("Bitwarden-Client-Name", "desktop")
        .header("Bitwarden-Client-Version", CLIENT_VERSION);
    if let Some(t) = token {
        r = r.bearer_auth(t);
    }
    if let Some(c) = content_type {
        r = r.header("Content-Type", c);
    }
    if let Some(e) = email {
        r = r.header("Auth-Email", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(e));
    }
    if let Some(b) = body {
        r = r.body(b);
    }
    let resp = r.send().map_err(|_| "Server nicht erreichbar (Adresse, Netzwerk oder Zertifikat prüfen)".to_string())?;
    let status = resp.status().as_u16();
    Ok(Resp { status, body: resp.text().unwrap_or_default() })
}

fn json_call(method: &str, url: &str, token: Option<&str>, body: Option<&Value>) -> Result<Resp, String> {
    send(method, url, token, body.map(|_| "application/json"), body.map(|b| b.to_string()), None)
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish()
}

pub fn normalize_server(s: &str) -> String {
    let s = s.trim().trim_end_matches('/');
    if s.starts_with("http://") || s.starts_with("https://") { s.to_string() } else { format!("https://{s}") }
}

fn prelogin(base: &str, email: &str) -> Result<Kdf, String> {
    let body = json!({ "email": email });
    let mut r = json_call("POST", &format!("{base}/identity/accounts/prelogin"), None, Some(&body))?;
    if r.status == 404 {
        r = json_call("POST", &format!("{base}/api/accounts/prelogin"), None, Some(&body))?;
    }
    if !r.ok() {
        return Err(r.error());
    }
    let p: api::PreloginResponse = api::from_value_lenient(r.json()).map_err(|e| e.to_string())?;
    Kdf::from_api(p.kdf, Some(p.kdf_iterations), p.kdf_memory, p.kdf_parallelism).map_err(|e| format!("Unsichere Server-Vorgabe abgelehnt: {e}"))
}

fn token_request(base: &str, pairs: &[(&str, &str)], email: Option<&str>) -> Result<Resp, String> {
    send("POST", &format!("{base}/identity/connect/token"), None, Some("application/x-www-form-urlencoded; charset=utf-8"), Some(form(pairs)), email)
}

impl Core {
    fn tokens(&self) -> Option<SharedTokens> {
        self.keys.get(shared::TOKENS_ACCOUNT).and_then(|t| serde_json::from_str(&t).ok())
    }

    fn save_tokens(&self, t: &SharedTokens) {
        let _ = self.keys.set(shared::TOKENS_ACCOUNT, &serde_json::to_string(t).unwrap_or_default());
    }

    /// Anmelden mit Master-Passwort (+ optional Zwei-Faktor-Code). Legt `vault.json`,
    /// Wrap-Key und Tokens an und entsperrt. Rechnet lange (Argon2): nicht im UI-Thread aufrufen.
    pub fn login(&self, server: &str, email: &str, password: &str, two_factor: Option<&str>) -> Result<Login, String> {
        let base = normalize_server(server);
        let email = crypto::normalize_email(email);
        let device_id = self.account().filter(|a| a.server == base).and_then(|_| self.device_id()).unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let kdf = prelogin(&base, &email)?;
        let master = MasterKey::derive(password, &email, kdf).map_err(|e| e.to_string())?;
        let hash = master.password_hash(password);
        let mut pairs = vec![
            ("grant_type", "password"),
            ("username", email.as_str()),
            ("password", hash.as_str()),
            ("scope", "api offline_access"),
            ("client_id", "desktop"),
            ("deviceType", "7"),
            ("deviceIdentifier", device_id.as_str()),
            ("deviceName", "nrzPass Bar"),
        ];
        if let Some(code) = two_factor {
            pairs.extend([("twoFactorToken", code), ("twoFactorProvider", "0"), ("twoFactorRemember", "0")]);
        }
        let r = token_request(&base, &pairs, Some(&email))?;
        let v = api::normalize_keys(r.json());
        if !r.ok() {
            if v.get("twoFactorProviders").and_then(Value::as_array).is_some() {
                return Ok(Login::TwoFactor);
            }
            return Err(r.error());
        }
        let t: TokenResponse = serde_json::from_value(v).map_err(|e| e.to_string())?;
        let protected = t.key.clone().ok_or("Server hat keinen Schlüssel geliefert")?;
        let user_key = crypto::unlock_user_key(&master, &protected).map_err(|_| "Schlüssel konnte nicht entschlüsselt werden".to_string())?;
        let r = json_call("GET", &format!("{base}/api/sync?excludeDomains=true"), Some(&t.access_token), None)?;
        if !r.ok() {
            return Err(r.error());
        }
        let (vault, wrap) = shared::build_vault(&base, &email, &device_id, &user_key, &r.json(), &shared::now_iso())?;
        // Erst Schluessel und Tokens, dann Datei: ohne Schluessel waere die Datei wertlos
        self.keys.set(shared::WRAP_KEY_ACCOUNT, &wrap.to_b64())?;
        let mut tokens = SharedTokens { server: base.clone(), ..Default::default() };
        tokens.rotated(t.access_token, t.refresh_token, t.expires_in, shared::now_ms());
        self.save_tokens(&tokens);
        write_atomic(&self.vault_path(), &serde_json::to_vec(&vault).map_err(|e| e.to_string())?).map_err(|e| e.message)?;
        let session = Session::open_file(&self.vault_path(), &wrap.to_b64()).map_err(|e| e.message)?;
        {
            let mut st = lock(&self.st);
            st.account = Some(Account { server: base.clone(), email });
            st.session = Some(session);
            st.wrap = Some(zeroize::Zeroizing::new(wrap.to_b64().to_string()));
            st.last = std::time::Instant::now();
        }
        let mut c = lock(&self.config);
        c.last_server = base;
        let _ = c.save(&self.dir);
        Ok(Login::Done)
    }

    fn device_id(&self) -> Option<String> {
        std::fs::read(self.vault_path()).ok().and_then(|b| serde_json::from_slice::<SharedVault>(&b).ok()).map(|v| v.device_id)
    }

    pub fn logout(&self) {
        {
            let mut st = lock(&self.st);
            st.session = None;
            st.wrap = None;
            st.account = None;
        }
        self.keys.delete(shared::WRAP_KEY_ACCOUNT);
        self.keys.delete(shared::TOKENS_ACCOUNT);
        let _ = std::fs::remove_file(self.vault_path());
        let _ = std::fs::remove_dir_all(self.dir.join("pending"));
    }

    /// Zugangstoken erneuern (Refresh-Token rotiert, Ergebnis in den Schluesselbund).
    fn refresh(&self, base: &str) -> Result<SharedTokens, String> {
        let mut t = self.tokens().filter(|t| t.server == base).ok_or("Nicht angemeldet")?;
        let r = token_request(base, &[("grant_type", "refresh_token"), ("client_id", "desktop"), ("refresh_token", &t.refresh)], None)?;
        if !r.ok() {
            return Err(if r.status == 400 || r.status == 401 { "Sitzung abgelaufen – bitte neu anmelden".into() } else { r.error() });
        }
        let n: TokenResponse = serde_json::from_value(api::normalize_keys(r.json())).map_err(|e| e.to_string())?;
        t.rotated(n.access_token, n.refresh_token, n.expires_in, shared::now_ms());
        self.save_tokens(&t);
        Ok(t)
    }

    /// JSON-Aufruf mit Token; bei 401 einmal erneuern.
    pub(crate) fn api(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value, String> {
        let base = self.account().ok_or("Nicht angemeldet")?.server;
        let mut t = self.tokens().filter(|t| t.server == base).ok_or("Nicht angemeldet")?;
        if t.access.is_empty() || t.expires_at < shared::now_ms() {
            t = self.refresh(&base)?;
        }
        let url = format!("{base}{path}");
        let mut r = json_call(method, &url, Some(&t.access), body)?;
        if r.status == 401 {
            t = self.refresh(&base)?;
            r = json_call(method, &url, Some(&t.access), body)?;
        }
        if r.ok() { Ok(r.json()) } else { Err(r.error()) }
    }

    /// Vorgemerkte Aenderungen hochladen, dann neuen Stand holen. Auch gesperrt moeglich:
    /// der Benutzerschluessel in `vault.json` bleibt unveraendert. Gibt die Zahl der Eintraege zurueck.
    pub fn sync(&self) -> Result<usize, String> {
        let _g = lock(&self.sync_lock);
        self.flush_pending()?;
        let sync = self.api("GET", "/api/sync?excludeDomains=true", None)?;
        let sync: api::SyncResponse = api::from_value_lenient(sync).map_err(|e| format!("Antwort unlesbar: {e}"))?;
        let mut vault: SharedVault = serde_json::from_slice(&std::fs::read(self.vault_path()).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        vault.profile = sync.profile;
        vault.ciphers = sync.ciphers;
        vault.updated = shared::now_iso();
        write_atomic(&self.vault_path(), &serde_json::to_vec(&vault).map_err(|e| e.to_string())?).map_err(|e| e.message)?;
        let n = vault.ciphers.len();
        // Entsperrt: Sitzung mit dem neuen Stand neu aufbauen
        let mut st = lock(&self.st);
        if let Some(wrap) = st.wrap.clone() {
            if let Ok(s) = Session::open_file(&self.vault_path(), &wrap) {
                st.session = Some(s);
            }
        }
        Ok(n)
    }

    pub fn sync_in_background(self: &Arc<Self>) {
        let me = self.clone();
        std::thread::spawn(move || {
            if me.account().is_some() {
                if let Err(e) = me.sync() {
                    eprintln!("nrzPass Bar: Abgleich fehlgeschlagen: {e}");
                }
            }
        });
    }

    /// Aenderung dauerhaft vormerken und im Hintergrund hochladen (offline: beim naechsten Abgleich).
    pub fn queue_upload(self: &Arc<Self>, up: PendingUpload) {
        let dir = self.dir.join("pending");
        if let Err(e) = std::fs::create_dir_all(&dir).map_err(|e| e.to_string()).and_then(|_| write_atomic(&dir.join(format!("{}.json", up.id)), &serde_json::to_vec(&up).unwrap_or_default()).map_err(|e| e.message)) {
            eprintln!("nrzPass Bar: Vormerken fehlgeschlagen: {e}");
        }
        self.sync_in_background();
    }

    fn flush_pending(&self) -> Result<(), String> {
        for entry in std::fs::read_dir(self.dir.join("pending")).into_iter().flatten().flatten() {
            let path = entry.path();
            let Some(p) = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<PendingUpload>(&b).ok()) else {
                let _ = std::fs::remove_file(&path);
                continue;
            };
            if !(p.path == "/api/ciphers" || p.path.starts_with("/api/ciphers/")) || !matches!(p.method.as_str(), "POST" | "PUT") {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            self.api(&p.method, &p.path, Some(&p.body))?;
            let _ = std::fs::remove_file(&path);
        }
        Ok(())
    }
}
