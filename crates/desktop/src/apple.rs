//! Autofill-Erweiterung (iOS 17+ / macOS 14+): die App gibt nach dem Entsperren den Tresor frei.
//!
//! * `vault.json` in der App Group: verschluesselte Eintraege + Profil aus `/api/sync` (so wie sie
//!   vom Server kommen) und der Benutzerschluessel, verschluesselt mit einem zufaelligen Schluessel.
//! * Dieser Schluessel liegt im gemeinsamen Schluesselbund (Zugriffsgruppe = App Group) mit
//!   `.userPresence`: die Erweiterung bekommt ihn nur nach Face ID / Touch ID / Geraetecode.
//! * Tokens liegen (ohne Biometrie, nur auf diesem Geraet) ebenfalls im Schluesselbund. Erneuert die
//!   Erweiterung ein Refresh-Token, tauscht die App ihr veraltetes Token beim naechsten Erneuern
//!   hier aus ([`before_request`]) – sonst wuerde die Rotation des Servers die App abmelden.
//! * Kennungen (Passwoerter, Einmalcodes, Passkeys) gehen an `ASCredentialIdentityStore`.
//! * Was die Erweiterung offline nicht hochladen konnte (`pending/*.json`), laedt die App hoch.
//!
//! Ohne Signatur mit App-Group-/Schluesselbund-Berechtigung (Apple-Entwicklerkonto) scheitern
//! Schluesselbund und Identity-Store – die App selbst funktioniert dann trotzdem normal.

use nrzpass_apple_ffi::session::write_atomic;
use nrzpass_apple_ffi::shared::{self, PendingUpload, SharedTokens};
use nrzpass_core::SymmetricKey;
use security_framework::access_control::{ProtectionMode, SecAccessControl};
use security_framework::passwords::{self, PasswordOptions};
use security_framework::passwords_options::AccessControlOptions;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;

/// Letzte `/api/sync`-Antwort je Server (Basis-URL, Rohtext).
static LAST_SYNC: Mutex<Option<(String, String)>> = Mutex::new(None);

pub enum Watched {
    None,
    Sync(String),
    Token(String),
}

fn base_before(url: &url::Url, marker: &str) -> Option<String> {
    let s = url.as_str();
    let i = s.find(marker)?;
    Some(s[..i].trim_end_matches('/').to_string())
}

// ---------------------------------------------------------------------------------------------
// Schluesselbund
// ---------------------------------------------------------------------------------------------

fn options(account: &str) -> PasswordOptions {
    let mut o = PasswordOptions::new_generic_password(shared::KEYCHAIN_SERVICE, account);
    o.set_access_group(shared::APP_GROUP);
    o.use_protected_keychain();
    o
}

fn keychain_err(e: security_framework::base::Error) -> String {
    if e.code() == -34018 {
        "Schlüsselbund: Berechtigung fehlt (App ist nicht mit App-Group-/Keychain-Entitlement signiert)".into()
    } else {
        format!("Schlüsselbund: {e}")
    }
}

fn keychain_set(account: &str, data: &[u8], access: SecAccessControl) -> Result<(), String> {
    // Erst loeschen: ein geschuetzter Eintrag liesse sich nur nach Face ID aktualisieren
    let _ = passwords::delete_generic_password_options(options(account));
    let mut o = options(account);
    o.set_access_control(access);
    passwords::set_generic_password_options(data, o).map_err(keychain_err)
}

fn read_tokens() -> Option<SharedTokens> {
    let raw = passwords::generic_password(options(shared::TOKENS_ACCOUNT)).ok()?;
    serde_json::from_slice(&raw).ok()
}

fn write_tokens(t: &SharedTokens) -> Result<(), String> {
    let access = SecAccessControl::create_with_protection(Some(ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly), 0)
        .map_err(keychain_err)?;
    keychain_set(shared::TOKENS_ACCOUNT, &serde_json::to_vec(t).unwrap_or_default(), access)
}

fn write_wrap_key(key: &SymmetricKey) -> Result<(), String> {
    let access = SecAccessControl::create_with_protection(
        Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
        AccessControlOptions::USER_PRESENCE.bits(),
    )
    .map_err(keychain_err)?;
    keychain_set(shared::WRAP_KEY_ACCOUNT, key.to_b64().as_bytes(), access)
}

// ---------------------------------------------------------------------------------------------
// HTTP beobachten (Sync-Antwort merken, Tokens abgleichen)
// ---------------------------------------------------------------------------------------------

/// Vor einer Anfrage: Sync merken; bei `grant_type=refresh_token` ein von der Erweiterung
/// ersetztes Refresh-Token durch das aktuelle tauschen.
pub fn before_request(url: &url::Url, body: &mut Option<String>) -> Watched {
    if url.path().ends_with("/api/sync") {
        return base_before(url, "/api/sync").map(Watched::Sync).unwrap_or(Watched::None);
    }
    if !url.path().ends_with("/identity/connect/token") {
        return Watched::None;
    }
    let Some(base) = base_before(url, "/identity/connect/token") else { return Watched::None };
    if let (Some(b), Some(t)) = (body.as_mut(), read_tokens().filter(|t| t.server == base)) {
        let pairs: Vec<(String, String)> = url::form_urlencoded::parse(b.as_bytes()).into_owned().collect();
        let refresh = pairs.iter().find(|(k, _)| k == "refresh_token").map(|(_, v)| v.clone());
        if let Some(newer) = refresh.as_deref().and_then(|r| t.replacement_for(r)) {
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in &pairs {
                ser.append_pair(k, if k == "refresh_token" { newer } else { v });
            }
            *b = ser.finish();
        }
    }
    Watched::Token(base)
}

#[derive(Deserialize)]
struct TokenResp {
    access_token: String,
    #[serde(default)]
    expires_in: i64,
    #[serde(default)]
    refresh_token: Option<String>,
}

/// Nach einer erfolgreichen Antwort.
pub fn after_response(w: Watched, _url: &url::Url, body: &str) {
    match w {
        Watched::None => {}
        Watched::Sync(base) => {
            *LAST_SYNC.lock().unwrap_or_else(|e| e.into_inner()) = Some((base, body.to_string()));
        }
        Watched::Token(base) => {
            let Some(mut t) = read_tokens().filter(|t| t.server == base) else { return };
            let Ok(r) = serde_json::from_str::<TokenResp>(body) else { return };
            t.rotated(r.access_token, r.refresh_token, r.expires_in, shared::now_ms());
            let _ = write_tokens(&t);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// App Group
// ---------------------------------------------------------------------------------------------

fn group_dir() -> Result<PathBuf, String> {
    use objc2_foundation::{NSFileManager, NSString};
    let fm = NSFileManager::defaultManager();
    let url = fm.containerURLForSecurityApplicationGroupIdentifier(&NSString::from_str(shared::APP_GROUP));
    if let Some(p) = url.and_then(|u| u.path()) {
        return Ok(PathBuf::from(p.to_string()));
    }
    // macOS ohne Signatur: gleicher Ort wie mit Berechtigung
    #[cfg(target_os = "macos")]
    if let Ok(home) = std::env::var("HOME") {
        return Ok(PathBuf::from(home).join("Library/Group Containers").join(shared::APP_GROUP));
    }
    Err("App Group nicht verfügbar (Berechtigung fehlt)".into())
}

// ---------------------------------------------------------------------------------------------
// ASCredentialIdentityStore
// ---------------------------------------------------------------------------------------------

fn replace_identities(ids: Option<&shared::Identities>) {
    use block2::RcBlock;
    use objc2::rc::Retained;
    use objc2::runtime::{AnyClass, Bool, ProtocolObject};
    use objc2::AnyThread;
    use objc2_authentication_services::*;
    use objc2_foundation::{NSArray, NSData, NSError, NSString};

    // replaceCredentialIdentityEntries + Passkeys gibt es erst ab iOS 17 / macOS 14
    if AnyClass::get(c"ASPasskeyCredentialIdentity").is_none() {
        return;
    }
    let mut list: Vec<Retained<ProtocolObject<dyn ASCredentialIdentity>>> = Vec::new();
    if let Some(ids) = ids {
        let service = |s: &str| unsafe {
            ASCredentialServiceIdentifier::initWithIdentifier_type(
                ASCredentialServiceIdentifier::alloc(),
                &NSString::from_str(s),
                ASCredentialServiceIdentifierType::URL,
            )
        };
        for p in &ids.passwords {
            let id = unsafe {
                ASPasswordCredentialIdentity::initWithServiceIdentifier_user_recordIdentifier(
                    ASPasswordCredentialIdentity::alloc(),
                    &service(&p.service),
                    &NSString::from_str(&p.user),
                    Some(&NSString::from_str(&p.record)),
                )
            };
            list.push(ProtocolObject::from_retained(id));
        }
        // Einmalcodes ab iOS 18 / macOS 15
        if AnyClass::get(c"ASOneTimeCodeCredentialIdentity").is_some() {
            for p in &ids.one_time_codes {
                let id = unsafe {
                    ASOneTimeCodeCredentialIdentity::initWithServiceIdentifier_label_recordIdentifier(
                        ASOneTimeCodeCredentialIdentity::alloc(),
                        &service(&p.service),
                        &NSString::from_str(&p.user),
                        Some(&NSString::from_str(&p.record)),
                    )
                };
                list.push(ProtocolObject::from_retained(id));
            }
        }
        let b64 = |s: &str| nrzpass_core::passkey::b64_any(s).unwrap_or_default();
        for k in &ids.passkeys {
            let id = unsafe {
                ASPasskeyCredentialIdentity::initWithRelyingPartyIdentifier_userName_credentialID_userHandle_recordIdentifier(
                    ASPasskeyCredentialIdentity::alloc(),
                    &NSString::from_str(&k.rp_id),
                    &NSString::from_str(&k.user_name),
                    &NSData::with_bytes(&b64(&k.credential_id)),
                    &NSData::with_bytes(&b64(&k.user_handle)),
                    Some(&NSString::from_str(&k.record)),
                )
            };
            list.push(ProtocolObject::from_retained(id));
        }
    }
    let arr = NSArray::from_retained_slice(&list);
    let done = RcBlock::new(|ok: Bool, err: *mut NSError| {
        if !ok.as_bool() {
            // Haeufigster Grund: Erweiterung in den Einstellungen nicht aktiviert
            let msg = unsafe { err.as_ref() }.map(|e| e.localizedDescription().to_string()).unwrap_or_default();
            eprintln!("nrzPass Autofill: Kennungen nicht gespeichert: {msg}");
        }
    });
    unsafe { ASCredentialIdentityStore::sharedStore().replaceCredentialIdentityEntries_completion(&arr, Some(&done)) };
}

// ---------------------------------------------------------------------------------------------
// Tauri-Befehle
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareTokens {
    access: String,
    refresh: String,
    #[serde(default)]
    expires_at: f64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ShareReq {
    server: String,
    email: String,
    device_id: String,
    user_key: String,
    tokens: ShareTokens,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ShareResult {
    items: usize,
    passwords: usize,
    passkeys: usize,
    one_time_codes: usize,
    /// Von der Erweiterung vorgemerkte Aenderungen, die jetzt hochgeladen wurden (dann neu abgleichen).
    uploaded: usize,
    /// Hinweise (z. B. fehlende Berechtigung ohne Entwicklerkonto); die App laeuft trotzdem.
    warnings: Vec<String>,
}

/// Nach Entsperren/Abgleich (Web-Tresor ruft das auf): Tresor fuer die Erweiterung freigeben.
#[tauri::command]
pub async fn autofill_share(state: tauri::State<'_, reqwest::Client>, req: ShareReq) -> Result<ShareResult, String> {
    let server = req.server.trim_end_matches('/').to_string();
    let sync = LAST_SYNC
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .filter(|(b, _)| *b == server)
        .map(|(_, s)| s.clone())
        .ok_or("Noch kein Abgleich mit diesem Server")?;
    let sync: serde_json::Value = serde_json::from_str(&sync).map_err(|e| e.to_string())?;
    let user_key = SymmetricKey::from_b64(&req.user_key).map_err(|_| "Benutzerschlüssel ungültig".to_string())?;
    let (vault, wrap) = shared::build_vault(&server, &req.email, &req.device_id, &user_key, &sync, &shared::now_iso())?;
    let mut keys = nrzpass_core::vault::KeyRing::new(user_key);
    keys.load_orgs(&vault.profile);
    let ids = shared::identities(&keys, &vault.ciphers);
    let mut out = ShareResult {
        items: vault.ciphers.len(),
        passwords: ids.passwords.len(),
        passkeys: ids.passkeys.len(),
        one_time_codes: ids.one_time_codes.len(),
        ..Default::default()
    };

    let dir = group_dir()?;
    write_atomic(&dir.join(shared::VAULT_FILE), &serde_json::to_vec(&vault).map_err(|e| e.to_string())?).map_err(|e| e.message)?;
    if let Err(e) = write_wrap_key(&wrap) {
        out.warnings.push(e);
    }
    let mut tokens = read_tokens().filter(|t| t.server == server).unwrap_or_default();
    tokens.server = server.clone();
    if tokens.refresh != req.tokens.refresh {
        if !tokens.refresh.is_empty() {
            tokens.supersedes.push(shared::token_hash(&tokens.refresh));
        }
        tokens.refresh = req.tokens.refresh.clone();
    }
    tokens.supersedes.retain(|h| *h != shared::token_hash(&tokens.refresh));
    tokens.access = req.tokens.access.clone();
    tokens.expires_at = req.tokens.expires_at;
    if let Err(e) = write_tokens(&tokens) {
        out.warnings.push(e);
    }
    replace_identities(Some(&ids));

    // Vorgemerkte Uploads der Erweiterung
    let pending = dir.join(shared::PENDING_DIR);
    for entry in std::fs::read_dir(&pending).into_iter().flatten().flatten() {
        let path = entry.path();
        let Ok(p) = std::fs::read(&path).map_err(|e| e.to_string()).and_then(|b| serde_json::from_slice::<PendingUpload>(&b).map_err(|e| e.to_string())) else {
            continue;
        };
        if !(p.path == "/api/ciphers" || p.path.starts_with("/api/ciphers/")) || !matches!(p.method.as_str(), "POST" | "PUT") {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        let method = if p.method == "POST" { reqwest::Method::POST } else { reqwest::Method::PUT };
        let r = state
            .request(method, format!("{server}{}", p.path))
            .bearer_auth(&req.tokens.access)
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
            .header("Device-Type", if cfg!(target_os = "ios") { "1" } else { "7" })
            .body(p.body.to_string())
            .send()
            .await;
        match r {
            Ok(r) if r.status().is_success() => {
                let _ = std::fs::remove_file(&path);
                out.uploaded += 1;
            }
            Ok(r) => out.warnings.push(format!("Vorgemerkter Passkey nicht hochgeladen ({})", r.status())),
            Err(_) => break,
        }
    }
    Ok(out)
}

/// Abmelden: Freigabe, Schluessel, Tokens und Kennungen entfernen.
#[tauri::command]
pub async fn autofill_clear() -> Result<(), String> {
    *LAST_SYNC.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let _ = passwords::delete_generic_password_options(options(shared::WRAP_KEY_ACCOUNT));
    let _ = passwords::delete_generic_password_options(options(shared::TOKENS_ACCOUNT));
    if let Ok(dir) = group_dir() {
        let _ = std::fs::remove_file(dir.join(shared::VAULT_FILE));
        let _ = std::fs::remove_dir_all(dir.join(shared::PENDING_DIR));
    }
    replace_identities(None);
    Ok(())
}
