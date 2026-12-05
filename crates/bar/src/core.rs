//! Zustand der App (Tresor, Sperre) und Methoden-Dispatch des Protokolls.
//! Kein UI-Code: Touch ID und Schluesselbund stecken hinter Traits (Tests nutzen Attrappen).

use crate::proto;
use crate::store::{Config, KeyStore, VAULT_NAME};
use nrzpass_apple_ffi::session::{AssertRequest, CreateRequest, Error, Session};
use nrzpass_apple_ffi::shared::{self, SharedVault};
use nrzpass_core::api::{Cipher, CipherLogin, LoginUri};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;
use zeroize::Zeroizing;

pub type Result<T> = std::result::Result<T, Error>;

/// Bestaetigung durch den Benutzer (Touch ID, Rueckfall Geraete-Passwort).
pub trait Confirm: Send + Sync {
    /// `reason` erscheint im System-Dialog. `false` = abgebrochen oder abgelehnt.
    fn confirm(&self, reason: &str) -> bool;
}

#[derive(Clone, Debug, PartialEq)]
pub struct Account {
    pub server: String,
    pub email: String,
}

pub(crate) struct State {
    pub session: Option<Session>,
    /// Schluessel von `vault.json`, nur solange entsperrt im Speicher.
    pub wrap: Option<Zeroizing<String>>,
    pub last: Instant,
    pub account: Option<Account>,
}

/// Eine Verbindung auf dem Socket. Geheimnisse gibt es erst, nachdem sich die Erweiterung
/// per `hello` mit einer erlaubten ID ausgewiesen hat (macht der Native-Host selbst).
#[derive(Default)]
pub struct Conn {
    pub origin_ok: bool,
}

pub struct Core {
    pub dir: PathBuf,
    pub(crate) confirm: Box<dyn Confirm>,
    pub keys: Box<dyn KeyStore>,
    pub(crate) st: Mutex<State>,
    /// Es steht immer nur eine Bestaetigung gleichzeitig an.
    prompt: Mutex<()>,
    pub(crate) sync_lock: Mutex<()>,
    pub config: Mutex<Config>,
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn to<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

fn host_matches_rp(url: &str, rp: &str) -> bool {
    let host = nrzpass_core::url::host_of(url);
    !rp.is_empty() && (host == rp || host.ends_with(&format!(".{rp}")))
}

impl Core {
    pub fn new(dir: PathBuf, confirm: Box<dyn Confirm>, keys: Box<dyn KeyStore>) -> Arc<Core> {
        let account = std::fs::read(dir.join(VAULT_NAME))
            .ok()
            .and_then(|b| serde_json::from_slice::<SharedVault>(&b).ok())
            .map(|v| Account { server: v.server, email: v.email });
        let config = Config::load(&dir);
        Arc::new(Core {
            dir,
            confirm,
            keys,
            st: Mutex::new(State { session: None, wrap: None, last: Instant::now(), account }),
            prompt: Mutex::new(()),
            sync_lock: Mutex::new(()),
            config: Mutex::new(config),
        })
    }

    pub fn vault_path(&self) -> PathBuf {
        self.dir.join(VAULT_NAME)
    }

    pub fn account(&self) -> Option<Account> {
        lock(&self.st).account.clone()
    }

    pub fn is_unlocked(&self) -> bool {
        lock(&self.st).session.is_some()
    }

    pub fn status(&self) -> Value {
        let st = lock(&self.st);
        json!({
            "loggedIn": st.account.is_some(),
            "locked": st.session.is_none(),
            "email": st.account.as_ref().map(|a| a.email.as_str()).unwrap_or(""),
            "server": st.account.as_ref().map(|a| a.server.as_str()).unwrap_or(""),
        })
    }

    pub fn lock(&self) {
        let mut st = lock(&self.st);
        st.session = None;
        st.wrap = None;
    }

    /// Auto-Sperre: regelmaessig aufrufen.
    pub fn tick(&self) {
        let minutes = lock(&self.config).auto_lock_minutes;
        let mut st = lock(&self.st);
        if minutes > 0 && st.session.is_some() && st.last.elapsed().as_secs() >= minutes * 60 {
            st.session = None;
            st.wrap = None;
        }
    }

    fn touch(&self) {
        lock(&self.st).last = Instant::now();
    }

    /// Entsperrt nach Bestaetigung (Touch ID) mit dem Schluessel aus dem Schluesselbund.
    fn unlock_confirmed(&self) -> Result<()> {
        if lock(&self.st).account.is_none() {
            return Err(Error::new("locked", "Nicht angemeldet – bitte in der Menüleiste anmelden"));
        }
        let wrap = self.keys.get(shared::WRAP_KEY_ACCOUNT).ok_or_else(|| Error::new("locked", "Schlüssel fehlt im Schlüsselbund – bitte neu anmelden"))?;
        let session = Session::open_file(&self.vault_path(), &wrap)?;
        let mut st = lock(&self.st);
        st.session = Some(session);
        st.wrap = Some(Zeroizing::new(wrap));
        st.last = Instant::now();
        Ok(())
    }

    /// Entsperren auf Wunsch (Menue oder Methode `unlock`). Gibt `true` zurueck, wenn eben entsperrt wurde.
    pub fn unlock(&self, reason: &str) -> Result<bool> {
        let _p = lock(&self.prompt);
        if self.is_unlocked() {
            self.touch();
            return Ok(false);
        }
        if lock(&self.st).account.is_none() {
            return Err(Error::new("locked", "Nicht angemeldet – bitte in der Menüleiste anmelden"));
        }
        if !self.confirm.confirm(reason) {
            return Err(Error::new("denied", "Abgebrochen"));
        }
        self.unlock_confirmed().map(|_| true)
    }

    fn with_session<T>(&self, f: impl FnOnce(&mut Session) -> Result<T>) -> Result<T> {
        let mut st = lock(&self.st);
        st.last = Instant::now();
        f(st.session.as_mut().ok_or_else(|| Error::new("locked", "nrzPass ist gesperrt"))?)
    }

    /// Geheimnis-Vorgang: entsperren falls noetig, `check` (URL-Abgleich) VOR der Bestaetigung,
    /// dann Touch ID genau fuer diesen Vorgang (ein frisches Entsperren zaehlt als Bestaetigung).
    fn secret<T>(&self, reason: &str, check: impl FnOnce(&Session) -> Result<()>, run: impl FnOnce(&mut Session) -> Result<T>) -> Result<T> {
        let _p = lock(&self.prompt);
        let mut confirmed = false;
        if !self.is_unlocked() {
            if lock(&self.st).account.is_none() {
                return Err(Error::new("locked", "Nicht angemeldet – bitte in der Menüleiste anmelden"));
            }
            if !self.confirm.confirm(reason) {
                return Err(Error::new("denied", "Abgebrochen"));
            }
            self.unlock_confirmed()?;
            confirmed = true;
        }
        self.with_session(|s| check(s))?;
        if !confirmed && !self.confirm.confirm(reason) {
            return Err(Error::new("denied", "Abgebrochen"));
        }
        self.with_session(run)
    }

    /// Verhindert Zugriff auf Eintraege, die nicht zur Seite passen (nicht dem Aufrufer vertrauen).
    fn require_match(s: &Session, record: &str, url: &str) -> Result<()> {
        if s.list(&[url.to_string()]).iter().any(|i| i.record == record && i.matches) {
            Ok(())
        } else {
            Err(Error::new("notFound", "Eintrag passt nicht zu dieser Seite"))
        }
    }

    /// Eine Anfrage bearbeiten (`{"id","method","params"}` -> Antwort).
    pub fn handle(self: &Arc<Self>, conn: &mut Conn, req: &Value) -> Value {
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
        match self.dispatch(conn, method, &params) {
            Ok(data) => proto::ok(&id, data),
            Err(e) => proto::err(&id, e.kind, &e.message),
        }
    }

    fn dispatch(self: &Arc<Self>, conn: &mut Conn, method: &str, p: &Value) -> Result<Value> {
        if method == "hello" {
            if let Some(origin) = p.get("origin").and_then(Value::as_str) {
                let id = origin.trim_start_matches("chrome-extension://").trim_end_matches('/');
                conn.origin_ok = lock(&self.config).extension_ids.iter().any(|i| i == id);
                if !conn.origin_ok {
                    return Err(Error::new("denied", "Diese Erweiterung ist in nrzPass Bar nicht eingetragen"));
                }
            }
            return Ok(json!({ "app": "nrzpass-bar", "version": env!("CARGO_PKG_VERSION"), "protocol": 1 }));
        }
        if !conn.origin_ok {
            return Err(Error::new("denied", "Nicht autorisiert (hello mit Erweiterungs-ID fehlt)"));
        }
        let s = |key: &str| p.get(key).and_then(Value::as_str).filter(|v| !v.is_empty()).ok_or_else(|| Error::new("invalid", format!("{key} fehlt")));
        match method {
            "status" => {
                self.touch();
                Ok(self.status())
            }
            "unlock" => {
                self.unlock("nrzPass entsperren")?;
                Ok(self.status())
            }
            "lock" => {
                self.lock();
                Ok(json!({}))
            }
            "list" => {
                let url = s("url")?;
                let host = nrzpass_core::url::host_of(url);
                self.unlock(&format!("Logins für {host} anzeigen"))?;
                self.with_session(|se| Ok(to(&se.list(&[url.to_string()]))))
            }
            "credential" => {
                let (record, url) = (s("record")?, s("url")?);
                let reason = format!("Passwort für {} ausfüllen", nrzpass_core::url::host_of(url));
                self.secret(&reason, |se| Self::require_match(se, record, url), |se| se.credential(record)).map(|c| to(&c))
            }
            "totp" => {
                let (record, url) = (s("record")?, s("url")?);
                let reason = format!("Einmalcode für {} abrufen", nrzpass_core::url::host_of(url));
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                self.secret(&reason, |se| Self::require_match(se, record, url), |se| se.totp(record, now)).map(|c| to(&c))
            }
            "passkeys" => {
                let rp = s("rpId")?;
                let allow: Vec<String> = p.get("allow").cloned().and_then(|a| serde_json::from_value(a).ok()).unwrap_or_default();
                self.unlock(&format!("Passkeys für {rp} suchen"))?;
                self.with_session(|se| Ok(to(&se.passkeys(rp, &allow))))
            }
            "passkeyAssert" => {
                let mut req: AssertRequest = serde_json::from_value(p.clone()).map_err(|e| Error::new("invalid", e.to_string()))?;
                let url = s("url")?;
                if !host_matches_rp(url, &req.rp_id) {
                    return Err(Error::new("invalid", "rpId passt nicht zur Seite"));
                }
                req.user_verified = true;
                let reason = format!("Mit Passkey bei {} anmelden", req.rp_id);
                self.secret(&reason, |_| Ok(()), |se| se.assert(&req)).map(|r| to(&r))
            }
            "passkeyRegister" => {
                let mut req: CreateRequest = serde_json::from_value(p.clone()).map_err(|e| Error::new("invalid", e.to_string()))?;
                let url = s("url")?;
                if !host_matches_rp(url, &req.rp_id) {
                    return Err(Error::new("invalid", "rpId passt nicht zur Seite"));
                }
                req.user_verified = true;
                let reason = format!("Passkey für {} anlegen", req.rp_id);
                let res = self.secret(&reason, |_| Ok(()), |se| se.create(&req))?;
                // Hochladen im Hintergrund; offline bleibt der Eintrag vorgemerkt
                self.queue_upload(res.upload.clone());
                let mut v = to(&res);
                if let Some(o) = v.as_object_mut() {
                    o.remove("upload");
                }
                Ok(v)
            }
            "saveLogin" => {
                let (url, user, pass) = (s("url")?, s("username")?, s("password")?);
                let host = nrzpass_core::url::host_of(url);
                let name = p.get("name").and_then(Value::as_str).filter(|n| !n.is_empty()).unwrap_or(&host).to_string();
                let reason = format!("Login für {host} speichern");
                let plain = Cipher {
                    cipher_type: 1,
                    name: Some(name),
                    login: Some(CipherLogin {
                        username: Some(user.into()),
                        password: Some(pass.into()),
                        uris: Some(vec![LoginUri { uri: Some(url.into()), ..Default::default() }]),
                        ..Default::default()
                    }),
                    edit: true,
                    ..Default::default()
                };
                let body = self.secret(&reason, |_| Ok(()), |se| se.encrypt(&plain))?;
                let created = self.api("POST", "/api/ciphers", Some(&serde_json::to_value(&body).unwrap_or(Value::Null))).map_err(|e| Error::new("io", e))?;
                let id = created.get("id").or_else(|| created.get("Id")).cloned().unwrap_or(Value::Null);
                self.sync_in_background();
                Ok(json!({ "id": id }))
            }
            _ => Err(Error::new("invalid", format!("Unbekannte Methode: {method}"))),
        }
    }
}
