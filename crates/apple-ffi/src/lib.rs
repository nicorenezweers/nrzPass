//! nrzPass fuer Apple-Plattformen.
//!
//! * [`shared`] – Format des gemeinsamen Zwischenspeichers in der App Group (App schreibt,
//!   Erweiterung liest) und die Kennungen fuer `ASCredentialIdentityStore`.
//! * [`session`] – entsperrter Tresor in der Autofill-Erweiterung (Passwoerter, Einmalcodes,
//!   Passkeys anmelden/anlegen) – die ganze Kryptografie kommt aus `nrzpass-core`.
//! * C-Schnittstelle (`include/nrzpass_apple.h`): jede Funktion nimmt JSON (UTF-8, nullterminiert)
//!   und gibt JSON zurueck: `{"ok":true,"data":...}` oder `{"ok":false,"kind":"...","error":"..."}`.
//!   Den Rueckgabewert mit `nrz_free` freigeben.
//!
//! Binaerfelder in Antworten sind base64 (Standard, mit Auffuellung), Eingaben duerfen base64
//! oder base64url sein.

pub mod account;
pub mod session;
pub mod shared;

use serde_json::{json, Value};
use session::{Error, Session};
use std::ffi::{c_char, CStr, CString};
use std::sync::Mutex;

static SESSION: Mutex<Option<Session>> = Mutex::new(None);

fn arg<T: serde::de::DeserializeOwned>(input: &Value) -> Result<T, Error> {
    serde_json::from_value(input.clone()).map_err(|e| Error::new("invalid", format!("Ungültige Anfrage: {e}")))
}

fn str_arg<'a>(input: &'a Value, key: &str) -> Result<&'a str, Error> {
    input.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| Error::new("invalid", format!("{key} fehlt")))
}

fn with_session<T>(f: impl FnOnce(&mut Session) -> Result<T, Error>) -> Result<T, Error> {
    let mut guard = SESSION.lock().unwrap_or_else(|e| e.into_inner());
    let s = guard.as_mut().ok_or_else(|| Error::new("locked", "nrzPass ist gesperrt"))?;
    f(s)
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Fuehrt einen Befehl aus (JSON rein, JSON raus). Grundlage aller C-Funktionen und der Tests.
pub fn dispatch(method: &str, input: &str) -> String {
    let input: Value = if input.trim().is_empty() { json!({}) } else { serde_json::from_str(input).unwrap_or(Value::Null) };
    let res = if input.is_null() { Err(Error::new("invalid", "Anfrage ist kein JSON")) } else { run(method, &input) };
    match res {
        Ok(data) => json!({ "ok": true, "data": data }).to_string(),
        Err(e) => json!({ "ok": false, "kind": e.kind, "error": e.message }).to_string(),
    }
}

fn to<T: serde::Serialize>(v: Result<T, Error>) -> Result<Value, Error> {
    v.map(|x| serde_json::to_value(x).unwrap_or(Value::Null))
}

fn run(method: &str, input: &Value) -> Result<Value, Error> {
    match method {
        "version" => Ok(json!({ "version": env!("CARGO_PKG_VERSION"), "appGroup": shared::APP_GROUP })),
        // {"vaultPath": "...", "wrapKey": "<base64>"} oder {"vault": "<json>", "wrapKey": ...}
        "open" => {
            let wrap = str_arg(input, "wrapKey")?;
            let s = match input.get("vaultPath").and_then(Value::as_str) {
                Some(p) => Session::open_file(std::path::Path::new(p), wrap)?,
                None => Session::open_json(str_arg(input, "vault")?, wrap)?,
            };
            let info = json!({ "server": s.vault.server, "email": s.vault.email, "items": s.vault.ciphers.len(), "updated": s.vault.updated });
            *SESSION.lock().unwrap_or_else(|e| e.into_inner()) = Some(s);
            Ok(info)
        }
        "close" => {
            SESSION.lock().unwrap_or_else(|e| e.into_inner()).take();
            Ok(Value::Null)
        }
        "status" => Ok(SESSION
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| json!({ "open": true, "server": s.vault.server, "email": s.vault.email, "deviceId": s.vault.device_id }))
            .unwrap_or(json!({ "open": false }))),
        "identities" => to(with_session(|s| Ok(s.identities()))),
        // {"services": ["https://example.com/login", "example.com"]}
        "list" => {
            let services: Vec<String> = input.get("services").cloned().map(serde_json::from_value).transpose().ok().flatten().unwrap_or_default();
            to(with_session(|s| Ok(s.list(&services))))
        }
        "credential" => to(with_session(|s| s.credential(str_arg(input, "record")?))),
        "totp" => to(with_session(|s| s.totp(str_arg(input, "record")?, input.get("time").and_then(Value::as_u64).unwrap_or_else(unix_secs)))),
        // {"rpId": "...", "allow": ["<base64>", ...]}
        "passkeys" => {
            let allow: Vec<String> = input.get("allow").cloned().map(serde_json::from_value).transpose().ok().flatten().unwrap_or_default();
            to(with_session(|s| Ok(s.passkeys(str_arg(input, "rpId")?, &allow))))
        }
        "passkeyAssert" => {
            let req = arg(input)?;
            to(with_session(|s| s.assert(&req)))
        }
        "passkeyRegister" => {
            let req = arg(input)?;
            to(with_session(|s| s.create(&req)))
        }
        // {"cipher": {...Klartext...}} -> CipherRequest
        "encryptCipher" => {
            let c = arg(input.get("cipher").unwrap_or(&Value::Null))?;
            to(with_session(|s| s.encrypt(&c)))
        }
        "decryptCipher" => to(with_session(|s| s.decrypt(str_arg(input, "record")?))),
        // {"cipher": <Antwort des Servers>, "replaces": "pending-..."}
        "storeCipher" => {
            let replaces = input.get("replaces").and_then(Value::as_str);
            to(with_session(|s| s.store_server_cipher(input.get("cipher").unwrap_or(&Value::Null), replaces)))
        }
        // Token-Verwaltung (Schluesselbund-Inhalt, siehe shared::SharedTokens)
        // {"tokens": {...}, "accessToken": "...", "refreshToken": "...", "expiresIn": 3600}
        // Anmeldung (zustandslos): Prelogin-Antwort pruefen -> KDF-Angaben
        "prelogin" => to(account::prelogin(input)),
        // {"password","email","kdf","kdfIterations","kdfMemory"?,"kdfParallelism"?} -> {"hash"}
        "loginHash" => {
            let req = arg(input)?;
            to(account::login_hash(&req).map(|h| json!({ "hash": h })))
        }
        // {"server","email","deviceId","password",<KDF>,"protectedKey"?,"sync"} -> {vault,wrapKey,identities,items}
        "buildVault" => {
            let req = arg(input)?;
            to(account::build_vault(&req))
        }
        // {"sync","wrapKey"} (Sitzung offen) -> wie buildVault, Wrap-Key bleibt
        "updateVault" => {
            let req: account::UpdateVaultRequest = arg(input)?;
            let mut guard = SESSION.lock().unwrap_or_else(|e| e.into_inner());
            let old = guard.as_ref().ok_or_else(|| Error::new("locked", "nrzPass ist gesperrt"))?;
            let (session, out) = account::update_vault(old, &req)?;
            *guard = Some(session);
            to(Ok(out))
        }
        "tokensRotated" => {
            let mut t: shared::SharedTokens = arg(input.get("tokens").unwrap_or(&Value::Null))?;
            t.rotated(
                str_arg(input, "accessToken")?.to_string(),
                input.get("refreshToken").and_then(Value::as_str).map(str::to_string),
                input.get("expiresIn").and_then(Value::as_i64).unwrap_or(3600),
                shared::now_ms(),
            );
            to(Ok(t))
        }
        _ => Err(Error::new("invalid", format!("Unbekannter Befehl: {method}"))),
    }
}

// ---------------------------------------------------------------------------------------------
// C-Schnittstelle
// ---------------------------------------------------------------------------------------------

/// # Safety
/// `p` muss NULL oder ein gueltiger, nullterminierter UTF-8-String sein.
unsafe fn read(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    CStr::from_ptr(p).to_string_lossy().into_owned()
}

fn give(s: String) -> *mut c_char {
    CString::new(s.replace('\0', "")).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

fn guarded(method: &str, input: String) -> *mut c_char {
    let out = std::panic::catch_unwind(|| dispatch(method, &input))
        .unwrap_or_else(|_| json!({ "ok": false, "kind": "internal", "error": "Interner Fehler" }).to_string());
    give(out)
}

/// Allgemeiner Aufruf: `method` wie in [`dispatch`], `input` JSON.
///
/// # Safety
/// Beide Zeiger NULL oder gueltige C-Strings. Ergebnis mit [`nrz_free`] freigeben.
#[no_mangle]
pub unsafe extern "C" fn nrz_call(method: *const c_char, input: *const c_char) -> *mut c_char {
    guarded(&read(method), read(input))
}

/// Gibt einen von nrzPass gelieferten String frei.
///
/// # Safety
/// `s` muss von einer `nrz_*`-Funktion stammen (oder NULL sein) und darf nur einmal freigegeben werden.
#[no_mangle]
pub unsafe extern "C" fn nrz_free(s: *mut c_char) {
    if !s.is_null() {
        let mut bytes = CString::from_raw(s).into_bytes();
        zeroize::Zeroize::zeroize(&mut bytes);
    }
}

macro_rules! ffi_fn {
    ($(#[$doc:meta])* $name:ident => $method:literal) => {
        $(#[$doc])*
        ///
        /// # Safety
        /// `input` NULL oder gueltiger C-String (JSON). Ergebnis mit [`nrz_free`] freigeben.
        #[no_mangle]
        pub unsafe extern "C" fn $name(input: *const c_char) -> *mut c_char {
            guarded($method, read(input))
        }
    };
}

ffi_fn!(
    /// Entsperrt den Zwischenspeicher: `{"vaultPath","wrapKey"}`.
    nrz_open => "open");
ffi_fn!(
    /// Sperrt (verwirft Schluessel und Eintraege im Speicher).
    nrz_close => "close");
ffi_fn!(
    /// Kennungen fuer `ASCredentialIdentityStore`.
    nrz_identities => "identities");
ffi_fn!(
    /// Logins fuer die Auswahl: `{"services":[...]}`.
    nrz_list => "list");
ffi_fn!(
    /// Benutzername + Passwort: `{"record"}`.
    nrz_credential => "credential");
ffi_fn!(
    /// Aktueller Einmalcode: `{"record"}`.
    nrz_totp => "totp");
ffi_fn!(
    /// Passende Passkeys: `{"rpId","allow":[...]}`.
    nrz_passkeys => "passkeys");
ffi_fn!(
    /// Passkey-Anmeldung: `{"credentialId","clientDataHash","rpId"?,"userVerified"?}`.
    nrz_passkey_assert => "passkeyAssert");
ffi_fn!(
    /// Passkey anlegen: `{"rpId","userHandle","userName","clientDataHash",...}`.
    nrz_passkey_register => "passkeyRegister");
ffi_fn!(
    /// Klartext-Eintrag verschluesseln: `{"cipher":{...}}`.
    nrz_encrypt_cipher => "encryptCipher");
ffi_fn!(
    /// Antwort des Servers in den Zwischenspeicher uebernehmen: `{"cipher","replaces"?}`.
    nrz_store_cipher => "storeCipher");
ffi_fn!(
    /// Prelogin-Antwort des Servers pruefen: Antwort von `/identity/accounts/prelogin`.
    nrz_prelogin => "prelogin");
ffi_fn!(
    /// Master-Passwort-Hash: `{"password","email","kdf","kdfIterations",...}`.
    nrz_login_hash => "loginHash");
ffi_fn!(
    /// `vault.json` + Wrap-Key nach Anmeldung und Sync: `{"server","email","deviceId","password",<KDF>,"sync"}`.
    nrz_build_vault => "buildVault");
ffi_fn!(
    /// Neuer Abgleich bei offener Sitzung: `{"sync","wrapKey"}`.
    nrz_update_vault => "updateVault");
ffi_fn!(
    /// Neue Tokens nach `/identity/connect/token` eintragen: `{"tokens","accessToken","refreshToken","expiresIn"}`.
    nrz_tokens_rotated => "tokensRotated");

#[cfg(test)]
mod tests;
