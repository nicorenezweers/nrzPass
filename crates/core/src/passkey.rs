//! Passkeys: ein vollstaendiger WebAuthn-Authenticator (ES256 / P-256), der seine Schluessel im
//! Bitwarden/Vaultwarden-Format (`login.fido2Credentials`) im Tresor ablegt. Damit sind Passkeys
//! zwischen nrzPass, Bitwarden und Vaultwarden austauschbar.
//!
//! Zwei Ebenen:
//! * **Authenticator** ([`register`], [`assert`]): arbeitet mit dem Hash der Client-Daten. So
//!   nutzen ihn auch die Credential-Provider von macOS und iOS, die nur diesen Hash bekommen.
//! * **Browser** ([`browser_create`], [`browser_get`]): nimmt die JSON-Optionen von
//!   `navigator.credentials.create/get` entgegen, prueft Herkunft und Relying Party, baut die
//!   `clientDataJSON` und liefert die Antwort im Format von `PublicKeyCredential.toJSON()`.
//!
//! Passkeys sind synchronisiert (Flags BE und BS), der Zaehler bleibt wie bei Bitwarden 0.

use crate::api::{Cipher, Fido2Credential};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// AAGUID von nrzPass (fest, damit Relying Parties den Anbieter erkennen koennen).
pub const AAGUID: [u8; 16] = [
    0x6e, 0x72, 0x7a, 0x50, 0x61, 0x73, 0x73, 0x4b, 0x9a, 0x51, 0x2f, 0x63, 0xd1, 0x0e, 0x44, 0xb7,
];
/// COSE-Algorithmus ES256.
pub const ES256: i64 = -7;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

/// Fehler mit dem Namen der DOMException, die der Browser werfen soll.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasskeyError {
    /// Herkunft/RP-ID passen nicht zusammen oder unsichere Seite.
    #[error("SecurityError: {0}")]
    Security(String),
    /// Kein unterstuetzter Algorithmus angefragt.
    #[error("NotSupportedError: {0}")]
    NotSupported(String),
    /// Fuer dieses Konto gibt es schon einen Passkey (excludeCredentials).
    #[error("InvalidStateError: Für dieses Konto gibt es schon einen Passkey.")]
    Exists,
    /// Abgebrochen oder kein passender Passkey.
    #[error("NotAllowedError: {0}")]
    NotAllowed(String),
    /// Ungueltige Anfrage oder beschaedigter Schluessel.
    #[error("TypeError: {0}")]
    Invalid(String),
}

impl PasskeyError {
    /// Name der DOMException (`SecurityError`, `NotAllowedError`, ...).
    pub fn dom_name(&self) -> &'static str {
        match self {
            PasskeyError::Security(_) => "SecurityError",
            PasskeyError::NotSupported(_) => "NotSupportedError",
            PasskeyError::Exists => "InvalidStateError",
            PasskeyError::NotAllowed(_) => "NotAllowedError",
            PasskeyError::Invalid(_) => "TypeError",
        }
    }
}

pub type Result<T> = std::result::Result<T, PasskeyError>;

fn invalid(msg: &str) -> PasskeyError {
    PasskeyError::Invalid(msg.into())
}

// ---------------------------------------------------------------------------------------------
// Kodierungen
// ---------------------------------------------------------------------------------------------

pub fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// base64url oder base64 (mit/ohne Padding) dekodieren.
pub fn b64_any(s: &str) -> Option<Vec<u8>> {
    let t = s.trim().trim_end_matches('=');
    URL_SAFE_NO_PAD.decode(t).ok().or_else(|| STANDARD.decode(s.trim()).ok()).or_else(|| {
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(t).ok()
    })
}

/// Rohe Credential-ID aus dem gespeicherten Text: GUID (Bitwarden) oder `b64.<base64url>`.
pub fn credential_id_bytes(stored: &str) -> Option<Vec<u8>> {
    if let Some(b) = stored.strip_prefix("b64.") {
        return b64_any(b);
    }
    match uuid::Uuid::parse_str(stored) {
        Ok(u) => Some(u.as_bytes().to_vec()),
        Err(_) => b64_any(stored),
    }
}

/// Gespeicherter Text fuer eine rohe Credential-ID (16 Bytes als GUID, sonst `b64.`).
pub fn credential_id_string(raw: &[u8]) -> String {
    match uuid::Uuid::from_slice(raw) {
        Ok(u) if raw.len() == 16 => u.hyphenated().to_string(),
        _ => format!("b64.{}", b64url(raw)),
    }
}

/// Minimaler CBOR-Kodierer (kanonisch, nur was WebAuthn braucht).
mod cbor {
    pub fn head(out: &mut Vec<u8>, major: u8, n: u64) {
        let m = major << 5;
        match n {
            0..=23 => out.push(m | n as u8),
            24..=0xff => out.extend([m | 24, n as u8]),
            0x100..=0xffff => {
                out.push(m | 25);
                out.extend((n as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                out.push(m | 26);
                out.extend((n as u32).to_be_bytes());
            }
            _ => {
                out.push(m | 27);
                out.extend(n.to_be_bytes());
            }
        }
    }
    pub fn int(out: &mut Vec<u8>, v: i64) {
        if v >= 0 {
            head(out, 0, v as u64)
        } else {
            head(out, 1, (-1 - v) as u64)
        }
    }
    pub fn bytes(out: &mut Vec<u8>, b: &[u8]) {
        head(out, 2, b.len() as u64);
        out.extend_from_slice(b);
    }
    pub fn text(out: &mut Vec<u8>, s: &str) {
        head(out, 3, s.len() as u64);
        out.extend_from_slice(s.as_bytes());
    }
    pub fn map(out: &mut Vec<u8>, len: usize) {
        head(out, 5, len as u64);
    }
}

/// COSE-Schluessel (EC2, P-256, ES256) aus dem oeffentlichen Punkt.
fn cose_key(sk: &SigningKey) -> Vec<u8> {
    let point = sk.verifying_key().to_encoded_point(false);
    let mut out = Vec::with_capacity(77);
    cbor::map(&mut out, 5);
    cbor::int(&mut out, 1);
    cbor::int(&mut out, 2);
    cbor::int(&mut out, 3);
    cbor::int(&mut out, ES256);
    cbor::int(&mut out, -1);
    cbor::int(&mut out, 1);
    cbor::int(&mut out, -2);
    cbor::bytes(&mut out, point.x().map(|x| x.as_slice()).unwrap_or_default());
    cbor::int(&mut out, -3);
    cbor::bytes(&mut out, point.y().map(|y| y.as_slice()).unwrap_or_default());
    out
}

fn auth_data(rp_id: &str, flags: u8, counter: u32, attested: Option<(&[u8], &SigningKey)>) -> Vec<u8> {
    let mut out = Vec::with_capacity(200);
    out.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    out.push(flags | if attested.is_some() { FLAG_AT } else { 0 });
    out.extend(counter.to_be_bytes());
    if let Some((id, sk)) = attested {
        out.extend_from_slice(&AAGUID);
        out.extend((id.len() as u16).to_be_bytes());
        out.extend_from_slice(id);
        out.extend(cose_key(sk));
    }
    out
}

fn attestation_object(auth: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(auth.len() + 32);
    cbor::map(&mut out, 3);
    cbor::text(&mut out, "fmt");
    cbor::text(&mut out, "none");
    cbor::text(&mut out, "attStmt");
    cbor::map(&mut out, 0);
    cbor::text(&mut out, "authData");
    cbor::bytes(&mut out, auth);
    out
}

fn flags(user_verified: bool) -> u8 {
    FLAG_UP | FLAG_BE | FLAG_BS | if user_verified { FLAG_UV } else { 0 }
}

// ---------------------------------------------------------------------------------------------
// Authenticator
// ---------------------------------------------------------------------------------------------

/// Anfrage zum Anlegen eines Passkeys.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterRequest {
    pub rp_id: String,
    #[serde(default)]
    pub rp_name: Option<String>,
    /// Benutzerkennung der Seite (roh, base64url).
    pub user_handle: String,
    #[serde(default)]
    pub user_name: Option<String>,
    #[serde(default)]
    pub user_display_name: Option<String>,
    /// SHA-256 der clientDataJSON (base64url).
    pub client_data_hash: String,
    /// Angefragte COSE-Algorithmen (leer = ES256 erlaubt).
    #[serde(default)]
    pub algorithms: Vec<i64>,
    #[serde(default = "yes")]
    pub user_verified: bool,
    /// ISO-Zeitpunkt fuer `creationDate`.
    #[serde(default)]
    pub now_iso: String,
}

fn yes() -> bool {
    true
}

/// Ergebnis von [`register`]: der neue (Klartext-)Passkey und die Daten fuer die Relying Party.
#[derive(Debug, Clone)]
pub struct Registration {
    pub credential: Fido2Credential,
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub attestation_object: Vec<u8>,
    /// SubjectPublicKeyInfo (DER).
    pub public_key: Vec<u8>,
}

/// Legt einen neuen Passkey an.
pub fn register(req: &RegisterRequest) -> Result<Registration> {
    if !req.algorithms.is_empty() && !req.algorithms.contains(&ES256) {
        return Err(PasskeyError::NotSupported("Nur ES256 (P-256) wird unterstützt.".into()));
    }
    if req.rp_id.is_empty() {
        return Err(invalid("RP-ID fehlt"));
    }
    let handle = b64_any(&req.user_handle).ok_or_else(|| invalid("Benutzerkennung ungültig"))?;
    if handle.is_empty() || handle.len() > 64 {
        return Err(invalid("Benutzerkennung muss 1–64 Bytes lang sein"));
    }
    let hash = b64_any(&req.client_data_hash).filter(|h| h.len() == 32).ok_or_else(|| invalid("Client-Daten-Hash ungültig"))?;
    let _ = hash;
    let sk = SigningKey::random(&mut rand_core::OsRng);
    let pkcs8 = sk.to_pkcs8_der().map_err(|_| invalid("Schlüssel"))?;
    let public_key = sk.verifying_key().to_public_key_der().map_err(|_| invalid("Schlüssel"))?.as_bytes().to_vec();
    let id = uuid::Uuid::new_v4();
    let raw_id = id.as_bytes().to_vec();
    let auth = auth_data(&req.rp_id, flags(req.user_verified), 0, Some((&raw_id, &sk)));
    let credential = Fido2Credential {
        credential_id: Some(id.hyphenated().to_string()),
        key_type: Some("public-key".into()),
        key_algorithm: Some("ECDSA".into()),
        key_curve: Some("P-256".into()),
        key_value: Some(b64url(pkcs8.as_bytes())),
        rp_id: Some(req.rp_id.clone()),
        user_handle: Some(b64url(&handle)),
        user_name: req.user_name.clone().filter(|s| !s.is_empty()),
        counter: Some("0".into()),
        rp_name: req.rp_name.clone().filter(|s| !s.is_empty()),
        user_display_name: req.user_display_name.clone().filter(|s| !s.is_empty()),
        discoverable: Some("true".into()),
        creation_date: Some(if req.now_iso.is_empty() { "1970-01-01T00:00:00.000Z".into() } else { req.now_iso.clone() }),
        extra: Default::default(),
    };
    Ok(Registration { credential, credential_id: raw_id, attestation_object: attestation_object(&auth), authenticator_data: auth, public_key })
}

/// Ergebnis von [`assert`].
#[derive(Debug, Clone)]
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// ECDSA-Signatur (DER).
    pub signature: Vec<u8>,
    pub user_handle: Vec<u8>,
}

fn signing_key(cred: &Fido2Credential) -> Result<SigningKey> {
    if cred.key_algorithm.as_deref().is_some_and(|a| a != "ECDSA") || cred.key_curve.as_deref().is_some_and(|c| c != "P-256") {
        return Err(PasskeyError::NotSupported("Schlüsseltyp wird nicht unterstützt".into()));
    }
    let der = Zeroizing::new(cred.key_value.as_deref().and_then(b64_any).ok_or_else(|| invalid("Schlüssel fehlt"))?);
    SigningKey::from_pkcs8_der(&der).map_err(|_| invalid("Schlüssel beschädigt"))
}

/// Meldet sich mit einem (entschluesselten) Passkey an: signiert authenticatorData || clientDataHash.
pub fn assert(cred: &Fido2Credential, client_data_hash: &[u8], user_verified: bool) -> Result<Assertion> {
    if client_data_hash.len() != 32 {
        return Err(invalid("Client-Daten-Hash ungültig"));
    }
    let rp_id = cred.rp_id.as_deref().ok_or_else(|| invalid("RP-ID fehlt"))?;
    let sk = signing_key(cred)?;
    let counter = cred.counter.as_deref().and_then(|c| c.parse::<u32>().ok()).unwrap_or(0);
    let auth = auth_data(rp_id, flags(user_verified), counter, None);
    let mut msg = auth.clone();
    msg.extend_from_slice(client_data_hash);
    let sig: DerSignature = sk.sign(&msg);
    Ok(Assertion {
        credential_id: cred.credential_id.as_deref().and_then(credential_id_bytes).ok_or_else(|| invalid("Credential-ID ungültig"))?,
        authenticator_data: auth,
        signature: sig.as_bytes().to_vec(),
        user_handle: cred.user_handle.as_deref().and_then(b64_any).unwrap_or_default(),
    })
}

// ---------------------------------------------------------------------------------------------
// Herkunft und Auswahl
// ---------------------------------------------------------------------------------------------

/// Prueft, ob `origin` die RP-ID `rp_id` verwenden darf (WebAuthn §5.1.3/§5.1.4), und gibt die
/// gueltige RP-ID zurueck (leer = Host der Herkunft).
pub fn validate_rp_id(origin: &str, rp_id: Option<&str>) -> Result<String> {
    let scheme = origin.split_once("://").map(|(s, _)| s.to_ascii_lowercase()).unwrap_or_default();
    let host = crate::url::host_of(origin);
    if host.is_empty() {
        return Err(PasskeyError::Security("Ungültige Herkunft".into()));
    }
    let local = host == "localhost" || host.ends_with(".localhost");
    if scheme != "https" && !(scheme == "http" && local) {
        return Err(PasskeyError::Security("Passkeys gibt es nur auf HTTPS-Seiten.".into()));
    }
    let rp = rp_id.map(|r| r.trim().trim_end_matches('.').to_ascii_lowercase()).filter(|r| !r.is_empty()).unwrap_or_else(|| host.clone());
    let is_ip = host.contains(':') || host.split('.').all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
    if is_ip {
        return if rp == host { Ok(rp) } else { Err(PasskeyError::Security("RP-ID passt nicht zur Seite".into())) };
    }
    if rp != host && !host.ends_with(&format!(".{rp}")) {
        return Err(PasskeyError::Security("RP-ID passt nicht zur Seite".into()));
    }
    // Keine oeffentliche Endung als RP-ID (z. B. "com" oder "co.uk")
    let base = crate::url::base_domain(&host);
    if host.contains('.') && rp != base && !rp.ends_with(&format!(".{base}")) {
        return Err(PasskeyError::Security("RP-ID ist eine öffentliche Endung".into()));
    }
    Ok(rp)
}

/// Gehoert ein Passkey zur RP-ID?
pub fn matches_rp(cred: &Fido2Credential, rp_id: &str) -> bool {
    cred.rp_id.as_deref().is_some_and(|r| r.eq_ignore_ascii_case(rp_id))
}

/// Ein passender Passkey in einem (entschluesselten) Eintrag.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Candidate {
    pub cipher_id: String,
    pub index: usize,
    pub cipher_name: String,
    pub rp_id: String,
    pub user_name: String,
    pub user_display_name: String,
    /// Rohe Credential-ID, base64url.
    pub credential_id: String,
    pub user_handle: String,
    pub creation_date: String,
}

/// Alle Passkeys eines Eintrags.
pub fn credentials(c: &Cipher) -> &[Fido2Credential] {
    c.login.as_ref().and_then(|l| l.fido2_credentials.as_deref()).unwrap_or_default()
}

/// Passende Passkeys fuer eine Anmeldung. `allow` = rohe Credential-IDs aus `allowCredentials`
/// (leer = alle auffindbaren Passkeys der RP).
pub fn candidates<'a>(ciphers: impl IntoIterator<Item = &'a Cipher>, rp_id: &str, allow: &[Vec<u8>]) -> Vec<Candidate> {
    let mut out = Vec::new();
    for c in ciphers {
        if c.deleted_date.is_some() {
            continue;
        }
        for (i, k) in credentials(c).iter().enumerate() {
            if !matches_rp(k, rp_id) {
                continue;
            }
            let Some(raw) = k.credential_id.as_deref().and_then(credential_id_bytes) else { continue };
            if allow.is_empty() {
                if k.discoverable.as_deref() == Some("false") {
                    continue;
                }
            } else if !allow.iter().any(|a| *a == raw) {
                continue;
            }
            out.push(Candidate {
                cipher_id: c.id.clone(),
                index: i,
                cipher_name: c.name.clone().unwrap_or_default(),
                rp_id: rp_id.to_string(),
                user_name: k.user_name.clone().unwrap_or_default(),
                user_display_name: k.user_display_name.clone().unwrap_or_default(),
                credential_id: b64url(&raw),
                user_handle: k.user_handle.clone().unwrap_or_default(),
                creation_date: k.creation_date.clone().unwrap_or_default(),
            });
        }
    }
    out
}

/// Gibt es fuer eine RP schon einen der ausgeschlossenen Passkeys (`excludeCredentials`)?
pub fn excluded<'a>(ciphers: impl IntoIterator<Item = &'a Cipher>, rp_id: &str, exclude: &[Vec<u8>]) -> bool {
    !exclude.is_empty()
        && ciphers.into_iter().filter(|c| c.deleted_date.is_none()).flat_map(credentials).any(|k| {
            matches_rp(k, rp_id) && k.credential_id.as_deref().and_then(credential_id_bytes).is_some_and(|raw| exclude.contains(&raw))
        })
}

/// Haengt einen neuen Passkey an einen Login an. Bitwarden erlaubt einen Passkey pro Eintrag;
/// ein vorhandener Passkey derselben RP und desselben Benutzers wird ersetzt.
pub fn attach(c: &mut Cipher, cred: Fido2Credential) {
    let login = c.login.get_or_insert_with(Default::default);
    let list = login.fido2_credentials.get_or_insert_with(Vec::new);
    list.retain(|k| !(k.rp_id == cred.rp_id && k.user_handle == cred.user_handle));
    list.push(cred);
}

/// Neuer Login-Eintrag fuer einen Passkey (Name = RP-Name, Adresse = https://<rp>).
pub fn new_login(cred: &Fido2Credential) -> Cipher {
    let rp = cred.rp_id.clone().unwrap_or_default();
    Cipher {
        cipher_type: crate::api::cipher_type::LOGIN,
        name: Some(cred.rp_name.clone().filter(|s| !s.is_empty()).unwrap_or_else(|| rp.clone())),
        login: Some(crate::api::CipherLogin {
            username: cred.user_name.clone(),
            uris: Some(vec![crate::api::LoginUri { uri: Some(format!("https://{rp}")), ..Default::default() }]),
            fido2_credentials: Some(vec![cred.clone()]),
            ..Default::default()
        }),
        edit: true,
        ..Default::default()
    }
}

/// Bester vorhandener Login fuer einen neuen Passkey: gleiche Seite, gleicher Benutzername, noch
/// ohne Passkey dieser RP.
pub fn suggest_target<'a>(ciphers: impl IntoIterator<Item = &'a Cipher>, rp_id: &str, user_name: &str) -> Option<String> {
    ciphers
        .into_iter()
        .filter(|c| c.deleted_date.is_none() && c.cipher_type == crate::api::cipher_type::LOGIN && c.edit)
        .find(|c| {
            let Some(l) = c.login.as_ref() else { return false };
            let same_user = !user_name.is_empty() && l.username.as_deref().is_some_and(|u| u.eq_ignore_ascii_case(user_name));
            let same_site = l.uris.iter().flatten().filter_map(|u| u.uri.as_deref()).any(|u| {
                let h = crate::url::host_of(u);
                h == rp_id || h.ends_with(&format!(".{rp_id}")) || rp_id.ends_with(&format!(".{h}"))
            });
            same_user && same_site && !credentials(c).iter().any(|k| matches_rp(k, rp_id))
        })
        .map(|c| c.id.clone())
}

// ---------------------------------------------------------------------------------------------
// Browser-Ebene (navigator.credentials)
// ---------------------------------------------------------------------------------------------

fn client_data(kind: &str, challenge: &str, origin: &str, cross_origin: bool, top_origin: Option<&str>) -> String {
    // Reihenfolge wie in WebAuthn §5.8.1.1 (manche Server pruefen sie)
    let mut s = format!(
        "{{\"type\":{},\"challenge\":{},\"origin\":{},\"crossOrigin\":{}",
        Value::from(kind),
        Value::from(challenge),
        Value::from(origin),
        cross_origin
    );
    if let Some(t) = top_origin.filter(|_| cross_origin) {
        s.push_str(&format!(",\"topOrigin\":{}", Value::from(t)));
    }
    s.push('}');
    s
}

fn origin_of(url: &str) -> String {
    let scheme = url.split_once("://").map(|(s, _)| s.to_ascii_lowercase()).unwrap_or_else(|| "https".into());
    let host = crate::url::host_of(url);
    let host = if host.contains(':') { format!("[{host}]") } else { host };
    match crate::url::explicit_port(url) {
        Some(p) if !((scheme == "https" && p == 443) || (scheme == "http" && p == 80)) => format!("{scheme}://{host}:{p}"),
        _ => format!("{scheme}://{host}"),
    }
}

fn ids(list: &Value) -> Vec<Vec<u8>> {
    list.as_array()
        .into_iter()
        .flatten()
        .filter(|d| d.get("type").and_then(Value::as_str).is_none_or(|t| t == "public-key"))
        .filter_map(|d| d.get("id").and_then(Value::as_str).and_then(b64_any))
        .collect()
}

fn challenge(options: &Value) -> Result<String> {
    let c = options.get("challenge").and_then(Value::as_str).and_then(b64_any).ok_or_else(|| invalid("challenge fehlt"))?;
    if c.len() < 16 {
        return Err(invalid("challenge zu kurz"));
    }
    Ok(b64url(&c))
}

/// Vorbereitete Registrierung: geprueft, aber noch nicht bestaetigt.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreatePlan {
    pub rp_id: String,
    pub rp_name: String,
    pub user_name: String,
    pub user_display_name: String,
    pub user_handle: String,
    pub client_data_json: String,
    pub algorithms: Vec<i64>,
    /// rohe IDs aus excludeCredentials (base64url)
    pub exclude: Vec<String>,
    pub user_verification: String,
    pub cred_props: bool,
}

/// Prueft `PublicKeyCredentialCreationOptions` (JSON, Binaerfelder base64url) fuer eine Seite.
/// `frame_url` ist die Adresse des aufrufenden Frames, `top_url` die der Seite.
pub fn browser_create_plan(options: &Value, frame_url: &str, top_url: &str) -> Result<CreatePlan> {
    let origin = origin_of(frame_url);
    let top = origin_of(top_url);
    let rp = options.get("rp").ok_or_else(|| invalid("rp fehlt"))?;
    let rp_id = validate_rp_id(&origin, rp.get("id").and_then(Value::as_str))?;
    let user = options.get("user").ok_or_else(|| invalid("user fehlt"))?;
    let handle = user.get("id").and_then(Value::as_str).and_then(b64_any).ok_or_else(|| invalid("user.id fehlt"))?;
    if handle.is_empty() || handle.len() > 64 {
        return Err(invalid("user.id muss 1–64 Bytes lang sein"));
    }
    let algorithms: Vec<i64> = options
        .get("pubKeyCredParams")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|p| p.get("type").and_then(Value::as_str).is_none_or(|t| t == "public-key"))
        .filter_map(|p| p.get("alg").and_then(Value::as_i64))
        .collect();
    if !algorithms.is_empty() && !algorithms.contains(&ES256) {
        return Err(PasskeyError::NotSupported("Die Seite verlangt einen Algorithmus außer ES256.".into()));
    }
    let sel = options.get("authenticatorSelection");
    if sel.and_then(|s| s.get("authenticatorAttachment")).and_then(Value::as_str) == Some("cross-platform") {
        return Err(PasskeyError::NotSupported("Die Seite verlangt einen Sicherheitsschlüssel.".into()));
    }
    let challenge = challenge(options)?;
    let cross = origin != top;
    Ok(CreatePlan {
        rp_name: rp.get("name").and_then(Value::as_str).unwrap_or(&rp_id).to_string(),
        rp_id,
        user_name: user.get("name").and_then(Value::as_str).unwrap_or_default().to_string(),
        user_display_name: user.get("displayName").and_then(Value::as_str).unwrap_or_default().to_string(),
        user_handle: b64url(&handle),
        client_data_json: client_data("webauthn.create", &challenge, &origin, cross, Some(&top)),
        algorithms,
        exclude: ids(options.get("excludeCredentials").unwrap_or(&Value::Null)).iter().map(|i| b64url(i)).collect(),
        user_verification: sel.and_then(|s| s.get("userVerification")).and_then(Value::as_str).unwrap_or("preferred").to_string(),
        cred_props: options.pointer("/extensions/credProps").and_then(Value::as_bool).unwrap_or(false),
    })
}

/// Fuehrt eine bestaetigte Registrierung aus: neuer Passkey + Antwort fuer die Seite
/// (Format `PublicKeyCredential.toJSON()`, Binaerfelder base64url).
pub fn browser_create(plan: &CreatePlan, now_iso: &str) -> Result<(Fido2Credential, Value)> {
    let hash = Sha256::digest(plan.client_data_json.as_bytes());
    let reg = register(&RegisterRequest {
        rp_id: plan.rp_id.clone(),
        rp_name: Some(plan.rp_name.clone()),
        user_handle: plan.user_handle.clone(),
        user_name: Some(plan.user_name.clone()),
        user_display_name: Some(plan.user_display_name.clone()),
        client_data_hash: b64url(&hash),
        algorithms: plan.algorithms.clone(),
        user_verified: true,
        now_iso: now_iso.to_string(),
    })?;
    let id = b64url(&reg.credential_id);
    let mut ext = json!({});
    if plan.cred_props {
        ext["credProps"] = json!({"rk": true});
    }
    let resp = json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": b64url(plan.client_data_json.as_bytes()),
            "attestationObject": b64url(&reg.attestation_object),
            "authenticatorData": b64url(&reg.authenticator_data),
            "publicKey": b64url(&reg.public_key),
            "publicKeyAlgorithm": ES256,
            "transports": ["hybrid", "internal"],
        },
        "clientExtensionResults": ext,
    });
    Ok((reg.credential, resp))
}

/// Vorbereitete Anmeldung.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GetPlan {
    pub rp_id: String,
    pub client_data_json: String,
    /// rohe IDs aus allowCredentials (base64url); leer = auffindbare Passkeys
    pub allow: Vec<String>,
    pub user_verification: String,
    pub mediation: String,
}

impl GetPlan {
    pub fn allow_raw(&self) -> Vec<Vec<u8>> {
        self.allow.iter().filter_map(|a| b64_any(a)).collect()
    }
}

impl CreatePlan {
    pub fn exclude_raw(&self) -> Vec<Vec<u8>> {
        self.exclude.iter().filter_map(|a| b64_any(a)).collect()
    }
}

/// Prueft `PublicKeyCredentialRequestOptions` (JSON) fuer eine Seite.
pub fn browser_get_plan(options: &Value, frame_url: &str, top_url: &str, mediation: &str) -> Result<GetPlan> {
    let origin = origin_of(frame_url);
    let top = origin_of(top_url);
    let rp_id = validate_rp_id(&origin, options.get("rpId").and_then(Value::as_str))?;
    let challenge = challenge(options)?;
    Ok(GetPlan {
        client_data_json: client_data("webauthn.get", &challenge, &origin, origin != top, Some(&top)),
        rp_id,
        allow: ids(options.get("allowCredentials").unwrap_or(&Value::Null)).iter().map(|i| b64url(i)).collect(),
        user_verification: options.get("userVerification").and_then(Value::as_str).unwrap_or("preferred").to_string(),
        mediation: mediation.to_string(),
    })
}

/// Meldet sich mit dem gewaehlten (entschluesselten) Passkey an; Antwort wie
/// `PublicKeyCredential.toJSON()`.
pub fn browser_get(plan: &GetPlan, cred: &Fido2Credential) -> Result<Value> {
    if !matches_rp(cred, &plan.rp_id) {
        return Err(PasskeyError::NotAllowed("Passkey gehört zu einer anderen Seite".into()));
    }
    let hash = Sha256::digest(plan.client_data_json.as_bytes());
    let a = assert(cred, &hash, true)?;
    if !plan.allow.is_empty() && !plan.allow_raw().contains(&a.credential_id) {
        return Err(PasskeyError::NotAllowed("Passkey ist nicht erlaubt".into()));
    }
    let id = b64url(&a.credential_id);
    Ok(json!({
        "id": id,
        "rawId": id,
        "type": "public-key",
        "authenticatorAttachment": "platform",
        "response": {
            "clientDataJSON": b64url(plan.client_data_json.as_bytes()),
            "authenticatorData": b64url(&a.authenticator_data),
            "signature": b64url(&a.signature),
            "userHandle": if a.user_handle.is_empty() { Value::Null } else { Value::from(b64url(&a.user_handle)) },
        },
        "clientExtensionResults": {},
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;

    fn create_opts() -> Value {
        json!({
            "rp": {"id": "example.com", "name": "Example"},
            "user": {"id": b64url(b"user-1"), "name": "nico@example.com", "displayName": "Nico"},
            "challenge": b64url(&[7u8; 32]),
            "pubKeyCredParams": [{"type": "public-key", "alg": -8}, {"type": "public-key", "alg": -7}],
            "authenticatorSelection": {"residentKey": "required", "userVerification": "required"},
            "extensions": {"credProps": true}
        })
    }

    #[test]
    fn rp_id_rules() {
        assert_eq!(validate_rp_id("https://login.example.com", Some("example.com")).unwrap(), "example.com");
        assert_eq!(validate_rp_id("https://example.com", None).unwrap(), "example.com");
        assert!(validate_rp_id("https://example.com", Some("evil.com")).is_err());
        assert!(validate_rp_id("https://example.com", Some("com")).is_err());
        assert!(validate_rp_id("https://shop.example.co.uk", Some("co.uk")).is_err());
        assert!(validate_rp_id("http://example.com", None).is_err());
        assert_eq!(validate_rp_id("http://localhost:3000", None).unwrap(), "localhost");
        assert!(validate_rp_id("https://notexample.com", Some("example.com")).is_err());
    }

    #[test]
    fn create_and_get_roundtrip() {
        let plan = browser_create_plan(&create_opts(), "https://www.example.com/signup", "https://www.example.com/").unwrap();
        assert_eq!(plan.rp_id, "example.com");
        let (cred, resp) = browser_create(&plan, "2026-12-01T00:00:00.000Z").unwrap();
        assert_eq!(resp["clientExtensionResults"]["credProps"]["rk"], true);
        let cd: Value = serde_json::from_slice(&b64_any(resp["response"]["clientDataJSON"].as_str().unwrap()).unwrap()).unwrap();
        assert_eq!(cd["type"], "webauthn.create");
        assert_eq!(cd["origin"], "https://www.example.com");
        // authData: rpIdHash, Flags UP|UV|BE|BS|AT, AAGUID, Credential-ID
        let ad = b64_any(resp["response"]["authenticatorData"].as_str().unwrap()).unwrap();
        assert_eq!(&ad[..32], Sha256::digest(b"example.com").as_slice());
        assert_eq!(ad[32], 0x5d);
        assert_eq!(&ad[37..53], &AAGUID);
        let raw = credential_id_bytes(cred.credential_id.as_deref().unwrap()).unwrap();
        assert_eq!(&ad[55..71], raw.as_slice());
        let ao = b64_any(resp["response"]["attestationObject"].as_str().unwrap()).unwrap();
        assert_eq!(ao[0], 0xa3);

        let cipher = Cipher { id: "c1".into(), name: Some("Example".into()), login: Some(crate::api::CipherLogin { fido2_credentials: Some(vec![cred.clone()]), ..Default::default() }), ..Default::default() };
        let found = candidates([&cipher], "example.com", &[]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].user_name, "nico@example.com");
        assert!(candidates([&cipher], "other.com", &[]).is_empty());
        assert!(excluded([&cipher], "example.com", &[raw.clone()]));

        let get_opts = json!({"challenge": b64url(&[9u8; 32]), "rpId": "example.com", "allowCredentials": [{"type": "public-key", "id": b64url(&raw)}]});
        let gp = browser_get_plan(&get_opts, "https://example.com/login", "https://example.com/login", "optional").unwrap();
        assert_eq!(candidates([&cipher], &gp.rp_id, &gp.allow_raw()).len(), 1);
        let ar = browser_get(&gp, &cred).unwrap();
        assert_eq!(ar["response"]["userHandle"], b64url(b"user-1"));
        // Signatur mit dem oeffentlichen Schluessel aus der Registrierung pruefen
        let vk = VerifyingKey::from_public_key_der(&b64_any(resp["response"]["publicKey"].as_str().unwrap()).unwrap()).unwrap();
        let mut msg = b64_any(ar["response"]["authenticatorData"].as_str().unwrap()).unwrap();
        msg.extend_from_slice(&Sha256::digest(gp.client_data_json.as_bytes()));
        let sig = Signature::from_der(&b64_any(ar["response"]["signature"].as_str().unwrap()).unwrap()).unwrap();
        vk.verify(&msg, &sig).unwrap();
    }

    #[test]
    fn rejects_unsupported_alg_and_cross_site() {
        let mut o = create_opts();
        o["pubKeyCredParams"] = json!([{"type": "public-key", "alg": -257}]);
        assert_eq!(browser_create_plan(&o, "https://example.com", "https://example.com").unwrap_err().dom_name(), "NotSupportedError");
        assert_eq!(browser_create_plan(&create_opts(), "https://evil.com", "https://evil.com").unwrap_err().dom_name(), "SecurityError");
    }

    #[test]
    fn credential_id_formats() {
        let raw = [1u8; 16];
        let s = credential_id_string(&raw);
        assert!(uuid::Uuid::parse_str(&s).is_ok());
        assert_eq!(credential_id_bytes(&s).unwrap(), raw);
        let long = [2u8; 32];
        let s = credential_id_string(&long);
        assert!(s.starts_with("b64."));
        assert_eq!(credential_id_bytes(&s).unwrap(), long);
    }

    #[test]
    fn encrypted_roundtrip_keeps_passkey() {
        use crate::vault::{decrypt_cipher, decrypt_listing, encrypt_cipher, reveal, KeyRing};
        let plan = browser_create_plan(&create_opts(), "https://example.com", "https://example.com").unwrap();
        let (cred, _) = browser_create(&plan, "2026-12-01T00:00:00.000Z").unwrap();
        let keys = KeyRing::new(crate::SymmetricKey::generate());
        let req = encrypt_cipher(&keys, &new_login(&cred)).unwrap();
        let k = &req.login.as_ref().unwrap().fido2_credentials.as_ref().unwrap()[0];
        assert!(k.key_value.as_deref().unwrap().starts_with("2."));
        assert!(k.rp_id.as_deref().unwrap().starts_with("2."));
        assert_eq!(k.creation_date.as_deref(), Some("2026-12-01T00:00:00.000Z"));
        let enc = Cipher { id: "1".into(), cipher_type: 1, name: req.name, login: req.login, edit: true, ..Default::default() };
        let list = decrypt_listing(&keys, &enc).unwrap();
        let lk = &credentials(&list)[0];
        assert_eq!(lk.rp_id.as_deref(), Some("example.com"));
        assert!(lk.key_value.as_deref().unwrap().starts_with("2."));
        let full = reveal(&keys, &list).unwrap();
        assert_eq!(credentials(&full)[0], cred);
        assert_eq!(credentials(&decrypt_cipher(&keys, &enc).unwrap())[0], cred);
    }
}
