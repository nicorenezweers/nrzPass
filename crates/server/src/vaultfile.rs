//! Tresor-Dateien im echten KeePass-Format (KDBX 4).
//!
//! Pro Benutzer existiert genau eine `vaults/<id>.kdbx`. Der Inhalt (Cipher-/Ordner-Datensaetze)
//! bleibt Zero-Knowledge: er enthaelt ausschliesslich die bereits vom Client verschluesselten
//! Bitwarden-EncStrings und wird zusaetzlich als Ganzes von KDBX (AES-256 + Argon2id) geschuetzt.
//! Der KDBX-Schluessel wird aus dem Master-Password-Login-Secret (masterPasswordHash) mit
//! Argon2id und benutzerspezifischem Salz abgeleitet – der Server sieht nie das Master-Passwort.

use crate::store::write_vault_file;
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use keepass::config::{CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig};
use keepass::db::{fields, Database, EntryId};
use keepass::DatabaseKey;
use serde::{Deserialize, Serialize};
use std::path::Path;
use zeroize::Zeroizing;

pub const FIELD_META: &str = "nrzpass.meta";
pub const FIELD_CIPHER: &str = "nrzpass.cipher";

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FolderRow {
    pub id: String,
    pub name: String,
    pub revision_ms: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CipherRow {
    pub id: String,
    pub folder_id: Option<String>,
    pub ctype: i64,
    pub favorite: i64,
    pub data: String,
    pub created_ms: i64,
    pub revision_ms: i64,
    pub deleted_ms: Option<i64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VaultData {
    #[serde(default)]
    pub folders: Vec<FolderRow>,
    #[serde(default)]
    pub ciphers: Vec<CipherRow>,
}

#[derive(Serialize, Deserialize)]
struct VaultMeta {
    #[serde(default)]
    folders: Vec<FolderRow>,
    #[serde(default)]
    format: i64,
}

/// Schluessel fuer die KDBX-Datei: Argon2id ueber dem Login-Secret des Benutzers + Salz.
pub fn derive_key(secret: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    // 32 MiB, 2 Durchlaeufe, 1 Thread: stark, aber pro Login/Passwortwechsel noch bezahlbar.
    let params = Params::new(32 * 1024, 2, 1, Some(32)).expect("gueltige Argon2-Parameter");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(secret.as_bytes(), salt, out.as_mut())
        .expect("Argon2id");
    out
}

/// Wie [`derive_key`], aber mit Base64-kodiertem Salz aus der Kontodatei.
pub fn derive_key_b64(secret: &str, salt_b64: &str) -> Zeroizing<[u8; 32]> {
    let salt = B64.decode(salt_b64).unwrap_or_else(|_| salt_b64.as_bytes().to_vec());
    derive_key(secret, &salt)
}

pub fn random_salt() -> String {
    use rand_core::{OsRng, RngCore};
    let mut s = [0u8; 16];
    OsRng.fill_bytes(&mut s);
    B64.encode(s)
}

pub fn key_hex(k: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(k.iter().map(|b| format!("{b:02x}")).collect())
}

fn kdbx_config() -> DatabaseConfig {
    let mut cfg = DatabaseConfig::default();
    cfg.version = keepass::CURRENT_TARGET_DATABASE_VERSION;
    cfg.outer_cipher_config = OuterCipherConfig::AES256;
    cfg.compression_config = CompressionConfig::GZip;
    cfg.inner_cipher_config = InnerCipherConfig::ChaCha20;
    cfg.kdf_config = KdfConfig::Argon2id {
        iterations: 2,
        memory: 16 * 1024 * 1024,
        parallelism: 1,
        version: kdbx_argon2::Version::Version13,
    };
    cfg
}

/// Parst die Eintraege einer KDBX-Datei in den internen Tresor-Datensatz.
pub fn load(path: &Path, key: &[u8; 32]) -> Result<VaultData, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path:?}: {e}"))?;
    parse(&bytes, key)
}

pub fn parse(bytes: &[u8], key: &[u8; 32]) -> Result<VaultData, String> {
    let kh = key_hex(key);
    let db = Database::parse(bytes, DatabaseKey::new().with_password(kh.as_str()))
        .map_err(|e| format!("KDBX-Datei laesst sich nicht oeffnen: {e}"))?;
    let mut out = VaultData::default();
    for e in db.root().entries() {
        if let Some(meta) = e.get(FIELD_META) {
            if let Ok(m) = serde_json::from_str::<VaultMeta>(meta) {
                out.folders = m.folders;
            }
        } else if let Some(c) = e.get(FIELD_CIPHER) {
            if let Ok(row) = serde_json::from_str::<CipherRow>(c) {
                out.ciphers.push(row);
            }
        }
    }
    Ok(out)
}

/// Schreibt den Tresor als KDBX-4-Datei (atomar, 0600).
pub fn save(path: &Path, key: &[u8; 32], data: &VaultData) -> Result<(), String> {
    let bytes = serialize(key, data, "nrzPass")?;
    write_vault_file(path, &bytes)
}

pub fn serialize(key: &[u8; 32], data: &VaultData, root_name: &str) -> Result<Vec<u8>, String> {
    let mut db = Database::with_config(kdbx_config());
    {
        let mut root = db.root_mut();
        root.name = root_name.chars().take(80).collect();
        let meta = serde_json::to_string(&VaultMeta { folders: data.folders.clone(), format: 1 }).map_err(|e| e.to_string())?;
        {
            let mut e = root.add_entry();
            e.set_unprotected(fields::TITLE, "nrzPass Metadaten");
            e.set_protected(FIELD_META, meta);
        }
        for c in &data.ciphers {
            let uuid = uuid::Uuid::parse_str(&c.id).unwrap_or_else(|_| uuid::Uuid::new_v4());
            let json = serde_json::to_string(c).map_err(|e| e.to_string())?;
            let mut e = root
                .add_entry_with_id(EntryId::from_uuid(uuid))
                .map_err(|_| "doppelte Eintrags-ID im Tresor".to_string())?;
            e.set_unprotected(fields::TITLE, format!("nrzpass:{}", c.id));
            e.set_protected(FIELD_CIPHER, json);
        }
    }
    let kh = key_hex(key);
    let mut buf = Vec::new();
    db.save(&mut buf, DatabaseKey::new().with_password(kh.as_str())).map_err(|e| format!("KDBX speichern: {e}"))?;
    Ok(buf)
}

/// Leere neue Tresor-Datei anlegen.
pub fn create_empty(path: &Path, key: &[u8; 32], root_name: &str) -> Result<(), String> {
    let bytes = serialize(key, &VaultData::default(), root_name)?;
    write_vault_file(path, &bytes)
}

/// Versiegelt einen KDBX-Schluessel fuer die Kontodatei (XChaCha20-Poly1305 mit Server-Schluessel).
pub fn seal_key(keys: &crate::keys::ServerKeys, key: &[u8; 32], user_id: &str) -> String {
    keys.seal(key, &format!("{user_id}:kdbx"))
}

pub fn open_key(keys: &crate::keys::ServerKeys, sealed: &str, user_id: &str) -> Option<Zeroizing<[u8; 32]>> {
    let raw = keys.open(sealed, &format!("{user_id}:kdbx"))?;
    if raw.len() != 32 {
        return None;
    }
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(&raw);
    Some(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_kdbx() {
        let key = derive_key("geheimer-login-hash", b"salz-salz-salz-12");
        let data = VaultData {
            folders: vec![FolderRow { id: "f1".into(), name: "2.abc".into(), revision_ms: 123 }],
            ciphers: vec![CipherRow {
                id: "11111111-2222-4333-8444-555555555555".into(),
                folder_id: Some("f1".into()),
                ctype: 1,
                favorite: 1,
                data: "{\"name\":\"2.xyz\"}".into(),
                created_ms: 1,
                revision_ms: 2,
                deleted_ms: None,
            }],
        };
        let bytes = serialize(&key, &data, "test").unwrap();
        // KDBX-Signatur
        assert_eq!(&bytes[..4], &[0x03, 0xd9, 0xa2, 0x9a]);
        // falscher Schluessel schlaegt fehl
        let wrong = derive_key("falsch", b"salz-salz-salz-12");
        assert!(parse(&bytes, &wrong).is_err());
        let back = parse(&bytes, &key).unwrap();
        assert_eq!(back.folders.len(), 1);
        assert_eq!(back.ciphers.len(), 1);
        assert_eq!(back.ciphers[0].data, data.ciphers[0].data);
        assert_eq!(back.ciphers[0].id, data.ciphers[0].id);
    }
}
