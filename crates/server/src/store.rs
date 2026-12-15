//! Dateibasierte Speicherung: kein SQL-Datenbanksystem mehr.
//!
//! Pro Benutzer gibt es:
//! * `accounts/<id>.json` – Kontometadaten (Login-Hash, KDF, Geraete, Tokens, Ereignisse, ...)
//! * `vaults/<id>.kdbx` – der eigentliche Tresor als echte KeePass-KDBX-4-Datei
//!
//! Alle Dateien werden atomar (Temp-Datei + Rename) mit Rechten 0600 geschrieben.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use tokio::sync::{Mutex, MutexGuard};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Device {
    pub id: String,
    pub identifier: String,
    pub name: String,
    pub dtype: i64,
    #[serde(default)]
    pub refresh_hash: Option<String>,
    #[serde(default)]
    pub refresh_expires: i64,
    #[serde(default)]
    pub remember_hash: Option<String>,
    #[serde(default)]
    pub remember_expires: i64,
    pub created_ms: i64,
    pub last_seen_ms: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct OldRefresh {
    pub hash: String,
    pub device_id: String,
    pub expires: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AccessToken {
    pub hash: String,
    pub user_id: String,
    pub device_id: String,
    pub expires: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Linked {
    pub id: String,
    pub data: String,
    pub revision_ms: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Event {
    pub kind: String,
    pub ip: Option<String>,
    pub device: Option<String>,
    pub at_ms: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct UserData {
    pub id: String,
    pub email: String,
    #[serde(default)]
    pub name: Option<String>,
    pub pw_hash: String,
    #[serde(default)]
    pub hint: Option<String>,
    /// Bitwarden: verschluesselter Benutzerschluessel (der Server kann ihn nicht oeffnen).
    pub akey: String,
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
    pub kdf: i64,
    pub kdf_iter: i64,
    #[serde(default)]
    pub kdf_mem: Option<i64>,
    #[serde(default)]
    pub kdf_par: Option<i64>,
    pub security_stamp: String,
    #[serde(default)]
    pub totp_secret: Option<String>,
    #[serde(default)]
    pub totp_last_step: i64,
    pub created_ms: i64,
    pub revision_ms: i64,
    #[serde(default)]
    pub failed_logins: i64,
    #[serde(default)]
    pub locked_until: i64,
    /// Salz fuer die KDBX-Schluesselableitung aus dem MasterPasswordHash.
    #[serde(default)]
    pub kdbx_salt: String,
    /// KDBX-Schluessel (32 Byte), mit dem Server-Schluessel versiegelt.
    #[serde(default)]
    pub kdbx_key: Option<String>,
    /// Alt-Daten wurden uebernommen, aber der Tresor ist noch mit einem zufaelligen
    /// Uebergangsschluessel statt mit dem Master-Passwort-Schluessel verschluesselt.
    #[serde(default)]
    pub legacy_pending: bool,
    #[serde(default)]
    pub devices: Vec<Device>,
    #[serde(default)]
    pub old_refresh: Vec<OldRefresh>,
    #[serde(default)]
    pub access_tokens: Vec<AccessToken>,
    #[serde(default)]
    pub linked: Vec<Linked>,
    #[serde(default)]
    pub events: Vec<Event>,
}

pub struct Store {
    dir: PathBuf,
    accounts: Mutex<HashMap<String, UserData>>,
    vault_gate: Mutex<()>,
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{parent:?}: {e}"))?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("{tmp:?}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("{path:?}: {e}"))
}

impl Store {
    pub fn load(data_dir: &Path) -> Result<Store, String> {
        let dir = data_dir.join("accounts");
        std::fs::create_dir_all(&dir).map_err(|e| format!("{dir:?}: {e}"))?;
        std::fs::create_dir_all(data_dir.join("vaults")).map_err(|e| e.to_string())?;
        std::fs::create_dir_all(data_dir.join("legacy")).map_err(|e| e.to_string())?;
        let mut map = HashMap::new();
        for e in std::fs::read_dir(&dir).map_err(|e| e.to_string())?.flatten() {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("json") {
                continue;
            }
            match std::fs::read(&p).ok().and_then(|b| serde_json::from_slice::<UserData>(&b).ok()) {
                Some(u) if !u.id.is_empty() => {
                    map.insert(u.id.clone(), u);
                }
                _ => eprintln!("WARNUNG: Kontodatei {:?} ist nicht lesbar und wird ignoriert", p),
            }
        }
        Ok(Store { dir: data_dir.to_path_buf(), accounts: Mutex::new(map), vault_gate: Mutex::new(()) })
    }

    pub fn data_dir(&self) -> &Path {
        &self.dir
    }

    pub fn vault_path(&self, user_id: &str) -> PathBuf {
        self.dir.join("vaults").join(format!("{user_id}.kdbx"))
    }

    pub fn legacy_path(&self, user_id: &str) -> PathBuf {
        self.dir.join("legacy").join(format!("{user_id}.json"))
    }

    /// Serialisiert alle Tresor-Lese-/Schreibvorgaenge (KDBX-Dateien sind nicht nebenlaeufig beschreibbar).
    pub async fn vault_gate(&self) -> MutexGuard<'_, ()> {
        self.vault_gate.lock().await
    }

    pub async fn find_by_email(&self, email: &str) -> Option<UserData> {
        let m = self.accounts.lock().await;
        m.values().find(|u| u.email.eq_ignore_ascii_case(email)).cloned()
    }

    pub async fn get(&self, id: &str) -> Option<UserData> {
        self.accounts.lock().await.get(id).cloned()
    }

    pub async fn count(&self) -> usize {
        self.accounts.lock().await.len()
    }

    pub async fn all(&self) -> Vec<UserData> {
        self.accounts.lock().await.values().cloned().collect()
    }

    /// Sucht ein gueltiges Zugriffstoken und liefert (Benutzer-ID, Geraete-ID, Ablauf).
    pub async fn by_token_hash(&self, hash: &str) -> Option<(String, String, i64)> {
        let m = self.accounts.lock().await;
        for u in m.values() {
            if let Some(t) = u.access_tokens.iter().find(|t| t.hash == hash) {
                return Some((u.id.clone(), t.device_id.clone(), t.expires));
            }
        }
        None
    }

    pub async fn put(&self, u: &UserData) -> Result<(), String> {
        let p = self.dir.join("accounts").join(format!("{}.json", u.id));
        let bytes = serde_json::to_vec(u).map_err(|e| e.to_string())?;
        let mut m = self.accounts.lock().await;
        write_atomic(&p, &bytes)?;
        m.insert(u.id.clone(), u.clone());
        Ok(())
    }

    pub async fn remove(&self, id: &str) -> Result<(), String> {
        let mut m = self.accounts.lock().await;
        let _ = std::fs::remove_file(self.dir.join("accounts").join(format!("{id}.json")));
        let _ = std::fs::remove_file(self.vault_path(id));
        let _ = std::fs::remove_file(self.legacy_path(id));
        m.remove(id);
        Ok(())
    }
}

pub fn write_vault_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_atomic(path, bytes)
}
