//! Ablage: Verzeichnis, Einstellungen, Schluesselbund.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Dienstname der Schluesselbund-Eintraege (Login-Schluesselbund, ohne Access-Group).
pub const KEYCHAIN_SERVICE: &str = "ch.zweers.nrzpass.bar";
pub const SOCKET_NAME: &str = "bar.sock";
pub const VAULT_NAME: &str = "vault.json";
pub const CONFIG_NAME: &str = "bar.json";

/// `~/Library/Application Support/nrzPass` (zum Testen per `NRZPASS_BAR_DIR` umlenkbar).
pub fn support_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("NRZPASS_BAR_DIR") {
        return PathBuf::from(d);
    }
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("Library/Application Support/nrzPass")
}

pub fn socket_path(dir: &Path) -> PathBuf {
    dir.join(SOCKET_NAME)
}

/// Einstellungen der Menueleisten-App (`bar.json`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Config {
    /// Erlaubte Erweiterungs-IDs (Chromium: 32 Zeichen a-p).
    pub extension_ids: Vec<String>,
    /// Minuten ohne Aktivitaet bis zur Sperre (0 = nie).
    pub auto_lock_minutes: u64,
    pub last_server: String,
}

impl Default for Config {
    fn default() -> Self {
        Config { extension_ids: Vec::new(), auto_lock_minutes: 5, last_server: String::new() }
    }
}

impl Config {
    pub fn load(dir: &Path) -> Config {
        std::fs::read(dir.join(CONFIG_NAME)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        nrzpass_apple_ffi::session::write_atomic(&dir.join(CONFIG_NAME), &serde_json::to_vec_pretty(self).unwrap_or_default())
            .map_err(|e| e.message)
    }
}

/// Gueltige Chromium-Erweiterungs-ID (32 Buchstaben a-p).
pub fn valid_extension_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// Erweiterungs-IDs aus freiem Text (Komma, Leerzeichen, auch ganze `chrome-extension://`-Adressen).
pub fn parse_extension_ids(text: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    for part in text.split(|c: char| c == ',' || c == ';' || c.is_whitespace()).filter(|p| !p.is_empty()) {
        let id = part.trim_start_matches("chrome-extension://").trim_end_matches('/').to_ascii_lowercase();
        if !valid_extension_id(&id) {
            return Err(format!("Ungültige Erweiterungs-ID: {part}"));
        }
        if !out.contains(&id) {
            out.push(id);
        }
    }
    Ok(out)
}

/// Ablage fuer Geheimnisse (Schluesselbund; in Tests im Speicher).
pub trait KeyStore: Send + Sync {
    fn get(&self, account: &str) -> Option<String>;
    fn set(&self, account: &str, value: &str) -> Result<(), String>;
    fn delete(&self, account: &str);
}

pub struct Keychain;

impl KeyStore for Keychain {
    fn get(&self, account: &str) -> Option<String> {
        security_framework::passwords::get_generic_password(KEYCHAIN_SERVICE, account).ok().and_then(|b| String::from_utf8(b).ok())
    }

    fn set(&self, account: &str, value: &str) -> Result<(), String> {
        security_framework::passwords::set_generic_password(KEYCHAIN_SERVICE, account, value.as_bytes())
            .map_err(|e| format!("Schlüsselbund: {e}"))
    }

    fn delete(&self, account: &str) {
        let _ = security_framework::passwords::delete_generic_password(KEYCHAIN_SERVICE, account);
    }
}

#[cfg(test)]
#[derive(Default)]
pub struct MemStore(std::sync::Mutex<std::collections::HashMap<String, String>>);

#[cfg(test)]
impl KeyStore for MemStore {
    fn get(&self, account: &str) -> Option<String> {
        self.0.lock().unwrap().get(account).cloned()
    }
    fn set(&self, account: &str, value: &str) -> Result<(), String> {
        self.0.lock().unwrap().insert(account.into(), value.into());
        Ok(())
    }
    fn delete(&self, account: &str) {
        self.0.lock().unwrap().remove(account);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_ids() {
        let a = "abcdefghijklmnopabcdefghijklmnop";
        assert_eq!(parse_extension_ids(&format!(" {a}, chrome-extension://{a}/ \n")).unwrap(), vec![a.to_string()]);
        assert!(parse_extension_ids("zzz").is_err());
        assert!(parse_extension_ids("ABCDEFGHIJKLMNOPABCDEFGHIJKLMNOQ").is_err());
        assert!(parse_extension_ids("").unwrap().is_empty());
    }
}
