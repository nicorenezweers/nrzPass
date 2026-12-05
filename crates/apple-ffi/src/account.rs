//! Anmeldung und Tresor-Aufbau fuer die iOS-App: Schluesselableitung und Verschluesselung laufen
//! in Rust, HTTP macht Swift. Alle Funktionen sind zustandslos (ausser `updateVault`).

use crate::session::{Error, Session};
use crate::shared::{self, Identities, SharedVault};
use nrzpass_core::api;
use nrzpass_core::crypto::{self, Kdf, MasterKey, SymmetricKey};
use nrzpass_core::vault::KeyRing;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// KDF-Angaben wie in der Server-API (`kdf`, `kdfIterations`, `kdfMemory`, `kdfParallelism`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct KdfInfo {
    pub kdf: i64,
    pub kdf_iterations: i64,
    #[serde(default)]
    pub kdf_memory: Option<i64>,
    #[serde(default)]
    pub kdf_parallelism: Option<i64>,
}

impl KdfInfo {
    fn to_kdf(&self) -> Result<Kdf, Error> {
        Kdf::from_api(self.kdf, Some(self.kdf_iterations), self.kdf_memory, self.kdf_parallelism)
            .map_err(|e| Error::new("security", format!("Unsichere Server-Vorgabe abgelehnt: {e}")))
    }

    fn from_kdf(k: &Kdf) -> KdfInfo {
        KdfInfo { kdf: k.kind(), kdf_iterations: k.iterations(), kdf_memory: k.memory(), kdf_parallelism: k.parallelism() }
    }
}

/// `prelogin`: Antwort von `/identity/accounts/prelogin` pruefen (Downgrade-Schutz) und normalisieren.
pub fn prelogin(response: &Value) -> Result<KdfInfo, Error> {
    let p: api::PreloginResponse =
        api::from_value_lenient(response.clone()).map_err(|e| Error::new("invalid", format!("Prelogin-Antwort unlesbar: {e}")))?;
    let info = KdfInfo { kdf: p.kdf, kdf_iterations: p.kdf_iterations, kdf_memory: p.kdf_memory, kdf_parallelism: p.kdf_parallelism };
    Ok(KdfInfo::from_kdf(&info.to_kdf()?))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LoginHashRequest {
    pub password: String,
    pub email: String,
    #[serde(flatten)]
    pub kdf: KdfInfo,
}

/// `loginHash`: Master-Passwort-Hash (base64) fuer `/identity/connect/token`.
pub fn login_hash(req: &LoginHashRequest) -> Result<String, Error> {
    let kdf = req.kdf.to_kdf()?;
    let master = MasterKey::derive(&req.password, &req.email, kdf)?;
    Ok(master.password_hash(&req.password))
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildVaultRequest {
    pub server: String,
    pub email: String,
    pub device_id: String,
    pub password: String,
    #[serde(flatten)]
    pub kdf: KdfInfo,
    /// Verschluesselter Benutzerschluessel (Feld `Key` der Token-Antwort); sonst `profile.key` aus dem Sync.
    #[serde(default)]
    pub protected_key: Option<String>,
    /// Antwort von `/api/sync`.
    pub sync: Value,
    #[serde(default)]
    pub now: Option<String>,
    /// Wenn gesetzt, schreibt Rust `vault.json` dorthin (und liefert den Inhalt nicht zurueck).
    #[serde(default)]
    pub path: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuildVaultResponse {
    /// Inhalt von `vault.json` (entfaellt, wenn `path` angegeben war).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vault: Option<SharedVault>,
    /// Neuer Schluessel fuer den Schluesselbund (base64).
    pub wrap_key: String,
    pub identities: Identities,
    pub items: usize,
}

fn response(vault: SharedVault, wrap: &SymmetricKey, keys: &KeyRing, path: Option<&str>) -> Result<BuildVaultResponse, Error> {
    let identities = shared::identities(keys, &vault.ciphers);
    let items = vault.ciphers.len();
    let vault = match path.filter(|p| !p.is_empty()) {
        Some(p) => {
            let bytes = serde_json::to_vec(&vault).map_err(|e| Error::new("internal", e.to_string()))?;
            crate::session::write_atomic(std::path::Path::new(p), &bytes)?;
            None
        }
        None => Some(vault),
    };
    Ok(BuildVaultResponse { vault, wrap_key: wrap.to_b64().to_string(), identities, items })
}

/// `buildVault`: nach Anmeldung + Sync. Leitet den Master-Schluessel ab, entschluesselt den
/// Benutzerschluessel und baut `vault.json` samt neuem Wrap-Key.
pub fn build_vault(req: &BuildVaultRequest) -> Result<BuildVaultResponse, Error> {
    let kdf = req.kdf.to_kdf()?;
    let master = MasterKey::derive(&req.password, &req.email, kdf)?;
    let protected = req
        .protected_key
        .clone()
        .filter(|k| !k.is_empty())
        .or_else(|| req.sync.get("profile").or_else(|| req.sync.get("Profile")).and_then(|p| p.get("key").or_else(|| p.get("Key"))).and_then(Value::as_str).map(str::to_string))
        .ok_or_else(|| Error::new("invalid", "Kein Benutzerschlüssel vom Server"))?;
    let user_key = crypto::unlock_user_key(&master, &protected).map_err(|_| Error::new("invalid", "Falsches Master-Passwort"))?;
    let now = req.now.clone().unwrap_or_else(shared::now_iso);
    let (vault, wrap) = shared::build_vault(&req.server, &req.email, &req.device_id, &user_key, &req.sync, &now).map_err(|e| Error::new("invalid", e))?;
    let mut keys = KeyRing::new(user_key);
    keys.load_orgs(&vault.profile);
    response(vault, &wrap, &keys, req.path.as_deref())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateVaultRequest {
    /// Antwort von `/api/sync`.
    pub sync: Value,
    /// Schluessel aus dem Schluesselbund (base64) – bleibt gleich.
    pub wrap_key: String,
    #[serde(default)]
    pub now: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
}

/// `updateVault`: neuer Abgleich bei entsperrter Sitzung (ohne Master-Passwort). Der Wrap-Key
/// bleibt, die Sitzung wird mit dem neuen Stand ersetzt.
pub fn update_vault(old: &Session, req: &UpdateVaultRequest) -> Result<(Session, BuildVaultResponse), Error> {
    let wrap = SymmetricKey::from_b64(req.wrap_key.trim()).map_err(|_| Error::new("locked", "Schlüssel aus dem Schlüsselbund ungültig"))?;
    let now = req.now.clone().unwrap_or_else(shared::now_iso);
    let (mut vault, _fresh) =
        shared::build_vault(&old.vault.server, &old.vault.email, &old.vault.device_id, &old.keys.user, &req.sync, &now).map_err(|e| Error::new("invalid", e))?;
    vault.wrapped_user_key = wrap.encrypt(&old.keys.user.to_bytes()).to_string();
    let text = serde_json::to_string(&vault).map_err(|e| Error::new("internal", e.to_string()))?;
    let session = Session::open_json(&text, &req.wrap_key)?;
    let out = response(vault, &wrap, &session.keys, req.path.as_deref())?;
    Ok((session, out))
}
