//! Entsperrter Tresor in der Autofill-Erweiterung: Kennungen, Passwoerter, Einmalcodes und
//! Passkeys (anmelden und neu anlegen). Alles mit dem Code aus `nrzpass-core`.

use crate::shared::{self, b64std, Identities, PendingUpload, SharedVault};
use nrzpass_core::api::{self, Cipher, CipherRequest};
use nrzpass_core::passkey::{self, b64_any, PasskeyError, RegisterRequest};
use nrzpass_core::vault::{self, KeyRing};
use nrzpass_core::SymmetricKey;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Fehler mit Art (fuer die Erweiterung: abbrechen, "kein Passkey", "gesperrt" ...).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    /// `locked`, `notFound`, `invalid`, `exists`, `notSupported`, `security`, `io`
    pub kind: &'static str,
    pub message: String,
}

impl Error {
    pub fn new(kind: &'static str, message: impl Into<String>) -> Error {
        Error { kind, message: message.into() }
    }
}

impl From<PasskeyError> for Error {
    fn from(e: PasskeyError) -> Error {
        let kind = match e {
            PasskeyError::Security(_) => "security",
            PasskeyError::NotSupported(_) => "notSupported",
            PasskeyError::Exists => "exists",
            PasskeyError::NotAllowed(_) => "notFound",
            PasskeyError::Invalid(_) => "invalid",
        };
        Error::new(kind, e.to_string())
    }
}

impl From<nrzpass_core::CryptoError> for Error {
    fn from(e: nrzpass_core::CryptoError) -> Error {
        Error::new("invalid", e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// Eintrag fuer die Auswahlliste der Erweiterung.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ListItem {
    pub record: String,
    pub name: String,
    pub username: String,
    pub uri: String,
    pub has_password: bool,
    pub has_totp: bool,
    pub passkeys: usize,
    /// Passt zu einer der angefragten Seiten.
    pub matches: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Credential {
    pub record: String,
    pub user: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OneTimeCode {
    pub code: String,
    pub remaining: u64,
}

/// Anfrage fuer eine Passkey-Anmeldung (Binaerfelder base64 oder base64url).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct AssertRequest {
    /// Rohe Credential-ID (aus `ASPasskeyCredentialIdentity.credentialID`).
    pub credential_id: String,
    /// Optional: nur diese RP zulassen.
    pub rp_id: String,
    pub client_data_hash: String,
    #[serde(default = "yes")]
    pub user_verified: bool,
}

fn yes() -> bool {
    true
}

/// Antwort fuer `ASPasskeyAssertionCredential` (Binaerfelder base64).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AssertResponse {
    pub record: String,
    pub rp_id: String,
    pub user_handle: String,
    pub credential_id: String,
    pub authenticator_data: String,
    pub signature: String,
}

/// Anfrage zum Anlegen eines Passkeys.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
pub struct CreateRequest {
    pub rp_id: String,
    pub rp_name: Option<String>,
    pub user_handle: String,
    pub user_name: String,
    pub user_display_name: Option<String>,
    pub client_data_hash: String,
    pub algorithms: Vec<i64>,
    /// Rohe IDs aus `excludeCredentials` (iOS 18+).
    pub exclude: Vec<String>,
    #[serde(default = "yes")]
    pub user_verified: bool,
    /// Bestimmten Login ergaenzen; leer = passenden Login suchen oder neuen anlegen.
    pub record: Option<String>,
}

/// Ergebnis fuer `ASPasskeyRegistrationCredential` plus der verschluesselte Eintrag zum Hochladen.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct CreateResponse {
    pub record: String,
    pub rp_id: String,
    pub credential_id: String,
    pub attestation_object: String,
    pub authenticator_data: String,
    /// `POST /api/ciphers` (neu) oder `PUT /api/ciphers/{id}` mit verschluesseltem Inhalt.
    pub upload: PendingUpload,
    /// Kennung fuer `ASCredentialIdentityStore`.
    pub identity: shared::PasskeyIdentity,
}

pub struct Session {
    pub vault: SharedVault,
    pub keys: KeyRing,
    path: Option<PathBuf>,
}

impl Drop for Session {
    fn drop(&mut self) {
        // Schluessel ueberschreiben sich selbst (SymmetricKey); Eintraege sind verschluesselt.
        self.vault.ciphers.clear();
    }
}

fn find<'a>(ciphers: &'a [Cipher], id: &str) -> Result<&'a Cipher> {
    ciphers.iter().find(|c| c.id == id && c.deleted_date.is_none()).ok_or_else(|| Error::new("notFound", "Eintrag nicht gefunden"))
}

fn page_url(service: &str) -> String {
    if service.contains("://") { service.to_string() } else { format!("https://{service}") }
}

impl Session {
    /// Oeffnet `vault.json` mit dem Schluessel aus dem Schluesselbund (base64).
    pub fn open_file(path: &Path, wrap_key_b64: &str) -> Result<Session> {
        let text = std::fs::read_to_string(path).map_err(|_| Error::new("locked", "Kein Tresor freigegeben – bitte nrzPass öffnen und entsperren"))?;
        let mut s = Session::open_json(&text, wrap_key_b64)?;
        s.path = Some(path.to_path_buf());
        Ok(s)
    }

    pub fn open_json(text: &str, wrap_key_b64: &str) -> Result<Session> {
        let vault: SharedVault = serde_json::from_str(text).map_err(|e| Error::new("invalid", format!("Zwischenspeicher unlesbar: {e}")))?;
        let wrap = SymmetricKey::from_b64(wrap_key_b64.trim()).map_err(|_| Error::new("locked", "Schlüssel aus dem Schlüsselbund ungültig"))?;
        let keys = vault.unlock(&wrap).map_err(|e| Error::new("locked", e))?;
        Ok(Session { vault, keys, path: None })
    }

    pub fn identities(&self) -> Identities {
        shared::identities(&self.keys, &self.vault.ciphers)
    }

    /// Alle Logins; zu `services` (URLs oder Domains) passende zuerst.
    pub fn list(&self, services: &[String]) -> Vec<ListItem> {
        let pages: Vec<String> = services.iter().filter(|s| !s.is_empty()).map(|s| page_url(s)).collect();
        let mut out: Vec<ListItem> = self
            .vault
            .ciphers
            .iter()
            .filter(|c| c.deleted_date.is_none() && c.cipher_type == api::cipher_type::LOGIN)
            .filter_map(|enc| vault::decrypt_listing(&self.keys, enc).ok())
            .map(|c| {
                let l = c.login.clone().unwrap_or_default();
                let uris: Vec<_> = l.uris.iter().flatten().filter_map(|u| Some((u.uri.clone()?, u.match_type))).collect();
                let matches = pages.iter().any(|p| uris.iter().any(|(u, m)| nrzpass_core::url::matches(u, p, *m)))
                    || pages.iter().any(|p| {
                        let host = nrzpass_core::url::host_of(p);
                        passkey::credentials(&c).iter().any(|k| {
                            k.rp_id.as_deref().is_some_and(|rp| host == rp || host.ends_with(&format!(".{rp}")))
                        })
                    });
                ListItem {
                    record: c.id.clone(),
                    name: c.name.clone().unwrap_or_default(),
                    username: l.username.clone().unwrap_or_default(),
                    uri: uris.first().map(|(u, _)| u.clone()).unwrap_or_default(),
                    has_password: l.password.as_deref().is_some_and(|p| !p.is_empty()),
                    has_totp: l.totp.as_deref().is_some_and(|p| !p.is_empty()),
                    passkeys: passkey::credentials(&c).len(),
                    matches,
                }
            })
            .collect();
        out.sort_by(|a, b| b.matches.cmp(&a.matches).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
        out
    }

    /// Benutzername und Passwort eines Logins.
    pub fn credential(&self, record: &str) -> Result<Credential> {
        let enc = find(&self.vault.ciphers, record)?;
        let full = vault::decrypt_cipher(&self.keys, enc)?;
        let mut l = full.login.clone().unwrap_or_default();
        let out = Credential { record: record.into(), user: l.username.take().unwrap_or_default(), password: l.password.take().unwrap_or_default() };
        let mut full = full;
        vault::wipe_secrets(&mut full);
        Ok(out)
    }

    /// Aktueller TOTP-Code eines Logins.
    pub fn totp(&self, record: &str, unix_secs: u64) -> Result<OneTimeCode> {
        let enc = find(&self.vault.ciphers, record)?;
        let secret = enc.login.as_ref().and_then(|l| l.totp.as_deref()).filter(|t| !t.is_empty()).ok_or_else(|| Error::new("notFound", "Kein 2FA-Schlüssel"))?;
        let listing = vault::decrypt_listing(&self.keys, enc)?;
        let plain = vault::open_secret(&self.keys, &listing, secret)?;
        let t = nrzpass_core::totp::Totp::parse(&plain).ok_or_else(|| Error::new("invalid", "2FA-Schlüssel ungültig"))?;
        Ok(OneTimeCode { code: t.code_at(unix_secs), remaining: t.remaining(unix_secs) })
    }

    /// Passende Passkeys fuer eine RP (Auswahl in der Erweiterung). `allow` = rohe IDs.
    pub fn passkeys(&self, rp_id: &str, allow: &[String]) -> Vec<passkey::Candidate> {
        let listing: Vec<Cipher> = self.vault.ciphers.iter().filter_map(|c| vault::decrypt_listing(&self.keys, c).ok()).collect();
        let allow: Vec<Vec<u8>> = allow.iter().filter_map(|a| b64_any(a)).collect();
        passkey::candidates(&listing, rp_id, &allow)
    }

    /// Meldet sich mit einem Passkey an (signiert authenticatorData || clientDataHash).
    pub fn assert(&self, req: &AssertRequest) -> Result<AssertResponse> {
        let want = b64_any(&req.credential_id).filter(|r| !r.is_empty()).ok_or_else(|| Error::new("invalid", "Credential-ID fehlt"))?;
        let hash = b64_any(&req.client_data_hash).filter(|h| h.len() == 32).ok_or_else(|| Error::new("invalid", "Client-Daten-Hash ungültig"))?;
        for enc in self.vault.ciphers.iter().filter(|c| c.deleted_date.is_none()) {
            let Ok(listing) = vault::decrypt_listing(&self.keys, enc) else { continue };
            let hit = passkey::credentials(&listing).iter().position(|k| {
                k.credential_id.as_deref().and_then(passkey::credential_id_bytes).is_some_and(|raw| raw == want)
                    && (req.rp_id.is_empty() || passkey::matches_rp(k, &req.rp_id))
            });
            let Some(i) = hit else { continue };
            let full = vault::reveal(&self.keys, &listing)?;
            let cred = &passkey::credentials(&full)[i];
            let a = passkey::assert(cred, &hash, req.user_verified)?;
            return Ok(AssertResponse {
                record: enc.id.clone(),
                rp_id: cred.rp_id.clone().unwrap_or_default(),
                user_handle: b64std(&a.user_handle),
                credential_id: b64std(&a.credential_id),
                authenticator_data: b64std(&a.authenticator_data),
                signature: b64std(&a.signature),
            });
        }
        Err(Error::new("notFound", "Passkey nicht gefunden – bitte nrzPass öffnen und abgleichen"))
    }

    /// Legt einen Passkey an, haengt ihn an einen passenden Login (oder einen neuen) und gibt
    /// den verschluesselten Eintrag zum Hochladen zurueck. Der lokale Zwischenspeicher wird
    /// sofort ergaenzt, damit der Passkey auch offline gleich benutzbar ist.
    pub fn create(&mut self, req: &CreateRequest) -> Result<CreateResponse> {
        let listing: Vec<Cipher> = self.vault.ciphers.iter().filter_map(|c| vault::decrypt_listing(&self.keys, c).ok()).collect();
        let exclude: Vec<Vec<u8>> = req.exclude.iter().filter_map(|e| b64_any(e)).collect();
        if passkey::excluded(&listing, &req.rp_id, &exclude) {
            return Err(PasskeyError::Exists.into());
        }
        let reg = passkey::register(&RegisterRequest {
            rp_id: req.rp_id.clone(),
            rp_name: req.rp_name.clone(),
            user_handle: req.user_handle.clone(),
            user_name: Some(req.user_name.clone()),
            user_display_name: req.user_display_name.clone(),
            client_data_hash: req.client_data_hash.clone(),
            algorithms: req.algorithms.clone(),
            user_verified: req.user_verified,
            now_iso: shared::now_iso(),
        })?;
        let target = match req.record.as_deref().filter(|r| !r.is_empty()) {
            Some(r) => Some(r.to_string()),
            None => passkey::suggest_target(&listing, &req.rp_id, &req.user_name),
        };
        let now = shared::now_iso();
        let (record, upload, cached) = match target {
            Some(id) => {
                let l = listing.iter().find(|c| c.id == id && c.deleted_date.is_none()).ok_or_else(|| Error::new("notFound", "Eintrag nicht gefunden"))?;
                if !l.edit {
                    return Err(Error::new("security", "Eintrag ist schreibgeschützt"));
                }
                let mut full = vault::reveal(&self.keys, l)?;
                passkey::attach(&mut full, reg.credential.clone());
                let body = vault::encrypt_cipher(&self.keys, &full)?;
                let mut cached = find(&self.vault.ciphers, &id)?.clone();
                cached.login = body.login.clone();
                (id.clone(), PendingUpload { id: uuid::Uuid::new_v4().to_string(), method: "PUT".into(), path: format!("/api/ciphers/{id}"), body: to_value(&body), created: now }, cached)
            }
            None => {
                let body = vault::encrypt_cipher(&self.keys, &passkey::new_login(&reg.credential))?;
                // Vorlaeufige ID bis zum naechsten Abgleich
                let id = format!("pending-{}", uuid::Uuid::new_v4());
                let cached = cipher_from_request(&id, &body, &now)?;
                (id, PendingUpload { id: uuid::Uuid::new_v4().to_string(), method: "POST".into(), path: "/api/ciphers".into(), body: to_value(&body), created: now }, cached)
            }
        };
        self.put_cipher(cached, None)?;
        Ok(CreateResponse {
            record: record.clone(),
            rp_id: req.rp_id.clone(),
            credential_id: b64std(&reg.credential_id),
            attestation_object: b64std(&reg.attestation_object),
            authenticator_data: b64std(&reg.authenticator_data),
            upload,
            identity: shared::PasskeyIdentity {
                rp_id: req.rp_id.clone(),
                user_name: req.user_name.clone(),
                credential_id: b64std(&reg.credential_id),
                user_handle: b64std(&b64_any(&req.user_handle).unwrap_or_default()),
                record,
            },
        })
    }

    /// Verschluesselt einen Klartext-Eintrag fuer `POST/PUT /api/ciphers`.
    pub fn encrypt(&self, plain: &Cipher) -> Result<CipherRequest> {
        Ok(vault::encrypt_cipher(&self.keys, plain)?)
    }

    /// Entschluesselt einen Eintrag vollstaendig (z. B. zum Bearbeiten).
    pub fn decrypt(&self, record: &str) -> Result<Cipher> {
        Ok(vault::decrypt_cipher(&self.keys, find(&self.vault.ciphers, record)?)?)
    }

    /// Antwort des Servers nach dem Hochladen uebernehmen (`replaces` = vorlaeufige ID).
    pub fn store_server_cipher(&mut self, cipher: &Value, replaces: Option<&str>) -> Result<String> {
        let c: Cipher = api::from_value_lenient(cipher.clone()).map_err(|e| Error::new("invalid", format!("Eintrag unlesbar: {e}")))?;
        let id = c.id.clone();
        self.put_cipher(c, replaces)?;
        Ok(id)
    }

    fn put_cipher(&mut self, c: Cipher, replaces: Option<&str>) -> Result<()> {
        let list = &mut self.vault.ciphers;
        list.retain(|x| x.id != c.id && Some(x.id.as_str()) != replaces);
        list.push(c);
        self.vault.updated = shared::now_iso();
        self.save()
    }

    /// `vault.json` atomar zurueckschreiben (wenn aus einer Datei geoeffnet).
    pub fn save(&self) -> Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        write_atomic(path, &serde_json::to_vec(&self.vault).map_err(|e| Error::new("io", e.to_string()))?)
    }
}

fn to_value<T: Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

/// Lokale Kopie eines neuen (noch nicht hochgeladenen) Eintrags im Sync-Format.
fn cipher_from_request(id: &str, body: &CipherRequest, now: &str) -> Result<Cipher> {
    let mut v = to_value(body);
    if let Some(o) = v.as_object_mut() {
        o.remove("lastKnownRevisionDate");
        o.insert("id".into(), Value::String(id.into()));
        o.insert("revisionDate".into(), Value::String(now.into()));
        o.insert("creationDate".into(), Value::String(now.into()));
        o.insert("edit".into(), Value::Bool(true));
        o.insert("object".into(), Value::String("cipher".into()));
    }
    serde_json::from_value(v).map_err(|e| Error::new("invalid", e.to_string()))
}

/// Datei ersetzen, ohne dass ein Leser je eine halbe Datei sieht (nur fuer den Besitzer lesbar).
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let io = |e: std::io::Error| Error::new("io", e.to_string());
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(io)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    std::fs::write(&tmp, data).map_err(io)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(io)
}
