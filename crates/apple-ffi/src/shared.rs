//! Gemeinsamer Tresor-Zwischenspeicher zwischen der nrzPass-App und der Autofill-Erweiterung
//! (App Group `group.ch.zweers.nrzpass`).
//!
//! Aufbau:
//! * `nrzPass/vault.json` ([`SharedVault`]): verschluesselte Eintraege und Profil genau so, wie
//!   `/api/sync` sie liefert, dazu der Benutzerschluessel – verschluesselt mit einem zufaelligen
//!   Schluessel ([`WRAP_KEY_ACCOUNT`]), der nur im Schluesselbund liegt und nur nach Face ID /
//!   Touch ID / Geraetecode herausgegeben wird (`.userPresence`).
//! * `nrzPass/pending/*.json` ([`PendingUpload`]): Aenderungen der Erweiterung, die offline nicht
//!   hochgeladen werden konnten; die App laedt sie beim naechsten Entsperren hoch.
//! * Schluesselbund-Eintrag [`TOKENS_ACCOUNT`] ([`SharedTokens`]): aktuelle Tokens, damit App und
//!   Erweiterung mit rotierenden Refresh-Tokens nicht gegeneinander arbeiten.

use nrzpass_core::api::{self, Cipher, Profile};
use nrzpass_core::crypto::{self, SymmetricKey};
use nrzpass_core::vault::{self, KeyRing};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// App Group (iOS/macOS) – auch Zugriffsgruppe der gemeinsamen Schluesselbund-Eintraege.
pub const APP_GROUP: &str = "group.ch.zweers.nrzpass";
/// Dienstname der Schluesselbund-Eintraege.
pub const KEYCHAIN_SERVICE: &str = "ch.zweers.nrzpass.autofill";
/// Schluesselbund: Schluessel, der den Benutzerschluessel in `vault.json` verschluesselt.
pub const WRAP_KEY_ACCOUNT: &str = "wrap-key";
/// Schluesselbund: [`SharedTokens`] als JSON.
pub const TOKENS_ACCOUNT: &str = "tokens";
/// Pfade relativ zum App-Group-Ordner.
pub const VAULT_FILE: &str = "nrzPass/vault.json";
pub const PENDING_DIR: &str = "nrzPass/pending";
pub const FORMAT_VERSION: u32 = 1;

/// Inhalt von `vault.json`.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SharedVault {
    pub version: u32,
    /// Basis-URL des Servers (ohne `/` am Ende).
    pub server: String,
    pub email: String,
    pub device_id: String,
    /// Benutzerschluessel als EncString, verschluesselt mit dem Schluessel aus dem Schluesselbund.
    pub wrapped_user_key: String,
    /// Profil aus `/api/sync` (privater Schluessel und Organisationsschluessel verschluesselt).
    pub profile: Profile,
    /// Eintraege aus `/api/sync`, unveraendert verschluesselt.
    pub ciphers: Vec<Cipher>,
    /// ISO-Zeitpunkt des letzten Abgleichs.
    pub updated: String,
}

/// Tokens fuer den Server, gemeinsam im Schluesselbund (ohne Biometrie, nur auf diesem Geraet).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct SharedTokens {
    pub server: String,
    pub access: String,
    pub refresh: String,
    /// Ablauf des Zugangstokens (ms seit 1970).
    pub expires_at: f64,
    /// SHA-256 (hex) frueherer Refresh-Tokens, die durch `refresh` ersetzt wurden. Wer noch einen
    /// davon hat (z. B. die App nach einer Erneuerung durch die Erweiterung), nimmt `refresh`.
    pub supersedes: Vec<String>,
}

impl SharedTokens {
    /// Nach einer Erneuerung: neues Token merken, das alte als ersetzt eintragen.
    pub fn rotated(&mut self, access: String, refresh: Option<String>, expires_in: i64, now_ms: f64) {
        if let Some(r) = refresh.filter(|r| !r.is_empty() && *r != self.refresh) {
            if !self.refresh.is_empty() {
                self.supersedes.push(token_hash(&self.refresh));
                let n = self.supersedes.len();
                if n > 8 {
                    self.supersedes.drain(..n - 8);
                }
            }
            self.refresh = r;
        }
        self.access = access;
        self.expires_at = now_ms + (expires_in.max(60) as f64 - 30.0) * 1000.0;
    }

    /// Ersetzt ein veraltetes Refresh-Token durch das aktuelle (sonst `None`).
    pub fn replacement_for(&self, refresh: &str) -> Option<&str> {
        (!self.refresh.is_empty() && refresh != self.refresh && self.supersedes.contains(&token_hash(refresh))).then_some(self.refresh.as_str())
    }
}

pub fn token_hash(t: &str) -> String {
    crypto::sha256_hex(t.as_bytes())
}

/// Von der Erweiterung vorgemerkter Upload (`POST /api/ciphers` oder `PUT /api/ciphers/{id}`).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PendingUpload {
    pub id: String,
    pub method: String,
    pub path: String,
    pub body: Value,
    pub created: String,
}

/// Baut `vault.json` nach einem Abgleich. Gibt den Zwischenspeicher und den neuen
/// Schluessel fuer den Schluesselbund (base64, 64 Bytes) zurueck.
pub fn build_vault(
    server: &str,
    email: &str,
    device_id: &str,
    user_key: &SymmetricKey,
    sync: &Value,
    now_iso: &str,
) -> Result<(SharedVault, SymmetricKey), String> {
    let sync: api::SyncResponse = api::from_value_lenient(sync.clone()).map_err(|e| format!("Sync-Antwort unlesbar: {e}"))?;
    let wrap = SymmetricKey::generate();
    let wrapped = wrap.encrypt(&user_key.to_bytes()).to_string();
    let v = SharedVault {
        version: FORMAT_VERSION,
        server: server.trim_end_matches('/').to_string(),
        email: email.to_string(),
        device_id: device_id.to_string(),
        wrapped_user_key: wrapped,
        profile: sync.profile,
        ciphers: sync.ciphers,
        updated: now_iso.to_string(),
    };
    Ok((v, wrap))
}

impl SharedVault {
    /// Benutzer- und Organisationsschluessel mit dem Schluessel aus dem Schluesselbund oeffnen.
    pub fn unlock(&self, wrap_key: &SymmetricKey) -> Result<KeyRing, String> {
        if self.version > FORMAT_VERSION {
            return Err("Zwischenspeicher stammt von einer neueren nrzPass-Version – bitte App aktualisieren".into());
        }
        let enc: crypto::EncString = self.wrapped_user_key.parse().map_err(|_| "Zwischenspeicher beschädigt".to_string())?;
        let raw = wrap_key.decrypt(&enc).map_err(|_| "Schlüssel passt nicht – bitte nrzPass öffnen und entsperren".to_string())?;
        let user = SymmetricKey::from_bytes(&raw).map_err(|e| e.to_string())?;
        let mut keys = KeyRing::new(user);
        keys.load_orgs(&self.profile);
        Ok(keys)
    }
}

/// Kennung fuer den Credential-Identity-Store (Passwort, Einmalcode oder Passkey).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Identities {
    pub passwords: Vec<PasswordIdentity>,
    pub one_time_codes: Vec<PasswordIdentity>,
    pub passkeys: Vec<PasskeyIdentity>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PasswordIdentity {
    /// `ASCredentialServiceIdentifier` vom Typ `.URL` (z. B. `https://example.com/login`).
    pub service: String,
    /// Benutzername bzw. Bezeichnung (Einmalcode).
    pub user: String,
    /// Eintrags-ID (`recordIdentifier`).
    pub record: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyIdentity {
    pub rp_id: String,
    pub user_name: String,
    /// Rohe Credential-ID, base64 (Standard, mit Auffuellung – `Data(base64Encoded:)`).
    pub credential_id: String,
    /// Rohe Benutzerkennung, base64.
    pub user_handle: String,
    pub record: String,
}

pub(crate) fn b64std(b: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(b)
}

/// Adresse fuer den Identity-Store (nur http/https; ohne Schema wird https angenommen).
fn service_url(uri: &str) -> Option<String> {
    let u = uri.trim();
    if u.is_empty() {
        return None;
    }
    let u = if u.contains("://") { u.to_string() } else { format!("https://{u}") };
    let lower = u.to_ascii_lowercase();
    (lower.starts_with("https://") || lower.starts_with("http://")).then_some(u).filter(|u| !nrzpass_core::url::host_of(u).is_empty())
}

/// Kennungen aller Logins (Passwoerter, Einmalcodes, Passkeys) fuer den Credential-Identity-Store.
/// `ciphers` sind die verschluesselten Eintraege; Geheimnisse werden dabei nicht entschluesselt.
pub fn identities(keys: &KeyRing, ciphers: &[Cipher]) -> Identities {
    let mut out = Identities::default();
    for enc in ciphers {
        if enc.deleted_date.is_some() || enc.cipher_type != api::cipher_type::LOGIN {
            continue;
        }
        let Ok(c) = vault::decrypt_listing(keys, enc) else { continue };
        let Some(l) = c.login.as_ref() else { continue };
        let name = c.name.clone().unwrap_or_default();
        let user = l.username.clone().unwrap_or_default();
        let has_pw = l.password.as_deref().is_some_and(|p| !p.is_empty());
        let has_totp = l.totp.as_deref().is_some_and(|p| !p.is_empty());
        let mut seen = std::collections::HashSet::new();
        for u in l.uris.iter().flatten() {
            if u.match_type == Some(5) {
                continue;
            }
            let Some(s) = u.uri.as_deref().and_then(service_url) else { continue };
            if !seen.insert(s.clone()) {
                continue;
            }
            if has_pw {
                out.passwords.push(PasswordIdentity { service: s.clone(), user: user.clone(), record: c.id.clone() });
            }
            if has_totp {
                let label = if user.is_empty() { name.clone() } else { user.clone() };
                out.one_time_codes.push(PasswordIdentity { service: s, user: label, record: c.id.clone() });
            }
        }
        for k in nrzpass_core::passkey::credentials(&c) {
            let (Some(rp), Some(raw)) = (k.rp_id.clone(), k.credential_id.as_deref().and_then(nrzpass_core::passkey::credential_id_bytes)) else {
                continue;
            };
            out.passkeys.push(PasskeyIdentity {
                rp_id: rp,
                user_name: k.user_name.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| user.clone()),
                credential_id: b64std(&raw),
                user_handle: b64std(&k.user_handle.as_deref().and_then(nrzpass_core::passkey::b64_any).unwrap_or_default()),
                record: c.id.clone(),
            });
        }
    }
    out
}

/// Jetzt als ISO-8601 (UTC, Millisekunden) – ohne Abhaengigkeit von chrono.
pub fn now_iso() -> String {
    let d = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    iso_from_unix_ms(d.as_millis() as i64)
}

pub fn now_ms() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as f64).unwrap_or(0.0)
}

pub fn iso_from_unix_ms(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Tage seit 1970 -> Datum (Howard Hinnant, civil_from_days)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        ms.rem_euclid(1000)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_dates() {
        assert_eq!(iso_from_unix_ms(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_from_unix_ms(1_796_083_200_123), "2026-12-01T00:00:00.123Z");
        assert_eq!(iso_from_unix_ms(951_782_400_000), "2000-02-29T00:00:00.000Z");
    }

    #[test]
    fn token_rotation() {
        let mut t = SharedTokens { server: "https://x".into(), refresh: "r1".into(), ..Default::default() };
        t.rotated("a2".into(), Some("r2".into()), 3600, 0.0);
        assert_eq!(t.refresh, "r2");
        assert_eq!(t.replacement_for("r1"), Some("r2"));
        assert_eq!(t.replacement_for("r2"), None);
        assert_eq!(t.replacement_for("fremd"), None);
        t.rotated("a3".into(), None, 3600, 0.0);
        assert_eq!(t.refresh, "r2");
        assert_eq!(t.access, "a3");
    }

    #[test]
    fn service_urls() {
        assert_eq!(service_url("example.com").as_deref(), Some("https://example.com"));
        assert_eq!(service_url("http://192.168.1.2:8490").as_deref(), Some("http://192.168.1.2:8490"));
        assert_eq!(service_url("androidapp://com.example"), None);
        assert_eq!(service_url(""), None);
    }
}
