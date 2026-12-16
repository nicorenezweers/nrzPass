//! `/identity/*`: Prelogin, Registrierung und Token (Passwort, Refresh, Zwei-Faktor).

use crate::auth::{self, log_event, ClientIp};
use crate::error::{ApiError, ApiResult};
use crate::store::{AccessToken, Device, OldRefresh, UserData};
use crate::util::{new_id, now_ms, random_token, token_hash};
use crate::vaultfile;
use crate::St;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use nrzpass_core::api::{self, PreloginRequest, PreloginResponse, RegisterRequest};
use nrzpass_core::crypto::{normalize_email, EncString, Kdf};
use serde_json::{json, Value};
use std::collections::HashMap;

pub const ACCESS_TTL_MS: i64 = 3600 * 1000;
pub const REFRESH_TTL_MS: i64 = 30 * 24 * 3600 * 1000;
pub const REMEMBER_TTL_MS: i64 = 30 * 24 * 3600 * 1000;
const MAX_FAILED: i64 = 5;

pub async fn prelogin(State(st): State<St>, ClientIp(ip): ClientIp, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    auth::limit_ip(&st, &ip)?;
    let req: PreloginRequest = api::from_value_lenient(body).map_err(|_| ApiError::bad("E-Mail fehlt."))?;
    let email = normalize_email(&req.email);
    let row = st.store.find_by_email(&email).await;
    // Unbekannte E-Mail: Standardwerte, damit niemand herausfindet, welche Konten es gibt
    let kdf = Kdf::DEFAULT;
    let known = row.is_some();
    let (kind, iter, mem, par) = match row {
        Some(u) => (u.kdf, u.kdf_iter, u.kdf_mem, u.kdf_par),
        None => (kdf.kind(), kdf.iterations(), kdf.memory(), kdf.parallelism()),
    };
    st.diag.add(format!(
        "prelogin {} bekannt={known} kdf={kind}/{iter}/{mem:?}/{par:?}",
        crate::diag::mask_email(&email)
    ));
    // Aktuelle Bitwarden-Clients (SDK-Prelogin) erwarten kdfSettings und salt; die alten
    // Felder bleiben fuer aeltere Clients erhalten (wie im offiziellen Bitwarden-Server).
    let pre: PreloginResponse = PreloginResponse {
        kdf: kind,
        kdf_iterations: iter,
        kdf_memory: mem,
        kdf_parallelism: par,
    };
    let mut v = serde_json::to_value(&pre).map_err(ApiError::internal)?;
    v["kdfSettings"] = json!({
        "kdfType": kind,
        "iterations": iter,
        "memory": mem,
        "parallelism": par
    });
    // Salz fuer die Master-Schluessel-Ableitung: bei nrzPass die normalisierte E-Mail.
    v["salt"] = json!(email);
    Ok(Json(v))
}

fn valid_email(e: &str) -> bool {
    let Some((local, domain)) = e.rsplit_once('@') else { return false };
    !local.is_empty() && domain.contains('.') && e.len() <= 254 && !e.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub fn is_enc(s: &str) -> bool {
    matches!(s.parse::<EncString>(), Ok(EncString::AesCbc256HmacSha256 { .. }))
}

fn valid_client_hash(h: &str) -> bool {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(h).map(|b| b.len() == 32).unwrap_or(false)
}

/// Leitet den KDBX-Schluessel aus dem Login-Secret ab (Argon2id + Kontosalz).
pub fn master_vault_key(u: &UserData, master_password_hash: &str) -> zeroize::Zeroizing<[u8; 32]> {
    vaultfile::derive_key_b64(master_password_hash, &u.kdbx_salt)
}

/// Schluesselt einen uebernommenen Alt-Tresor beim ersten Login auf den Master-Schluessel um.
pub fn rekey_pending_vault(st: &St, u: &mut UserData, master_password_hash: &str) -> Result<(), String> {
    if !u.legacy_pending {
        return Ok(());
    }
    let path = st.store.vault_path(&u.id);
    let old = match u.kdbx_key.as_deref().and_then(|s| vaultfile::open_key(&st.keys, s, &u.id)) {
        Some(k) => k,
        None => return Err("Uebergangsschluessel des Tresors fehlt".into()),
    };
    let data = if path.exists() {
        vaultfile::load(&path, &old)?
    } else {
        vaultfile::VaultData::default()
    };
    let new_key = master_vault_key(u, master_password_hash);
    vaultfile::save(&path, &new_key, &data)?;
    u.kdbx_key = Some(vaultfile::seal_key(&st.keys, &new_key, &u.id));
    u.legacy_pending = false;
    Ok(())
}

pub async fn register(State(st): State<St>, ClientIp(ip): ClientIp, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    auth::limit_ip(&st, &ip)?;
    let req: RegisterRequest = api::from_value_lenient(body).map_err(|e| ApiError::bad(&format!("Ungueltige Anfrage: {e}")))?;
    let email = normalize_email(&req.email);
    if !valid_email(&email) {
        return Err(ApiError::bad("Bitte eine gueltige E-Mail-Adresse angeben."));
    }
    if !valid_client_hash(&req.master_password_hash) {
        return Err(ApiError::bad("Ungueltiger Master-Passwort-Hash."));
    }
    if !is_enc(&req.key) {
        return Err(ApiError::bad("Ungueltiger Kontoschluessel."));
    }
    let kdf = Kdf::from_api(req.kdf, Some(req.kdf_iterations), req.kdf_memory, req.kdf_parallelism)
        .map_err(|e| ApiError::bad(&e.to_string()))?;
    let hint = req.master_password_hint.filter(|h| !h.trim().is_empty());
    if hint.as_deref().map(|h| h.chars().count() > 200).unwrap_or(false) {
        return Err(ApiError::bad("Der Hinweis darf hoechstens 200 Zeichen lang sein."));
    }
    let name = req.name.map(|n| n.chars().take(100).collect::<String>());
    let (public_key, private_key) = match req.keys {
        Some(k) if !k.encrypted_private_key.is_empty() => {
            if !is_enc(&k.encrypted_private_key) {
                return Err(ApiError::bad("Ungueltiger privater Schluessel."));
            }
            (Some(k.public_key), Some(k.encrypted_private_key))
        }
        _ => (None, None),
    };

    let pw_hash = auth::hash_password_async(req.master_password_hash.clone()).await?;
    let users = st.store.count().await;
    if users > 0 {
        if !st.cfg.signups_allowed {
            return Err(ApiError::forbidden("Registrierung ist auf diesem Server geschlossen."));
        }
        if !st.cfg.signups_domains.is_empty() {
            let domain = email.rsplit_once('@').map(|(_, d)| d).unwrap_or("");
            if !st.cfg.signups_domains.iter().any(|d| d == domain) {
                return Err(ApiError::forbidden("Diese E-Mail-Domain ist fuer die Registrierung nicht freigegeben."));
            }
        }
    }
    let id = new_id();
    if st.store.find_by_email(&email).await.is_some() {
        return Err(ApiError::bad("Fuer diese E-Mail gibt es schon ein Konto."));
    }
    let now = now_ms();
    let mut u = UserData {
        id: id.clone(),
        email: email.clone(),
        name,
        pw_hash,
        hint,
        akey: req.key,
        private_key,
        public_key,
        kdf: kdf.kind(),
        kdf_iter: kdf.iterations(),
        kdf_mem: kdf.memory(),
        kdf_par: kdf.parallelism(),
        security_stamp: new_id(),
        created_ms: now,
        revision_ms: now,
        kdbx_salt: vaultfile::random_salt(),
        ..Default::default()
    };
    // Eigenen KeePass-Tresor anlegen: Schluessel aus Master-Passwort-Hash abgeleitet.
    let key = master_vault_key(&u, &req.master_password_hash);
    let _gate = st.store.vault_gate().await;
    vaultfile::create_empty(&st.store.vault_path(&id), &key, &email).map_err(ApiError::internal)?;
    u.kdbx_key = Some(vaultfile::seal_key(&st.keys, &key, &id));
    log_event(&mut u, "register", Some(&ip), None);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(json!({"object": "register", "captchaBypassToken": null})))
}

/// Access-Token als signiertes JWT. Die Bitwarden-Apps (iOS/Android) parsen das Access-Token
/// als JWT und lesen daraus Kontoangaben (`sub`, `email`, `email_verified`, `name`, `premium`,
/// `amr`, `exp`); ein opakes Zufallstoken laesst den Login in der App scheitern.
fn jwt_access_token(st: &St, u: &UserData, now: i64) -> String {
    let now_s = now / 1000;
    let exp_s = (now + ACCESS_TTL_MS) / 1000;
    let header = B64URL.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = B64URL.encode(
        json!({
            "iss": "nrzPass",
            "sub": u.id,
            "email": u.email,
            "email_verified": true,
            "name": u.name.as_deref(),
            "premium": true,
            "amr": ["Application"],
            "iat": now_s,
            "nbf": now_s,
            "exp": exp_s
        })
        .to_string(),
    );
    let signing_input = format!("{header}.{payload}");
    let sig = B64URL.encode(st.keys.jwt_sign(signing_input.as_bytes()));
    format!("{signing_input}.{sig}")
}

/// Antwort fuer erfolgreiche Anmeldung (inkl. `masterPasswordUnlock` fuer aktuelle Bitwarden-Clients).
fn token_response(u: &UserData, access: &str, refresh: &str, remember: Option<String>) -> Response {
    let kdf = json!({
        "kdfType": u.kdf,
        "iterations": u.kdf_iter,
        "memory": u.kdf_mem,
        "parallelism": u.kdf_par
    });
    let mut v = json!({
        "access_token": access,
        "expires_in": ACCESS_TTL_MS / 1000,
        "token_type": "Bearer",
        "refresh_token": refresh,
        "Key": u.akey,
        "PrivateKey": u.private_key,
        "AccountKeys": null,
        "Kdf": u.kdf,
        "KdfIterations": u.kdf_iter,
        "KdfMemory": u.kdf_mem,
        "KdfParallelism": u.kdf_par,
        "ResetMasterPassword": false,
        "ForcePasswordReset": false,
        "scope": "api offline_access",
        "MasterPasswordPolicy": null,
        "TwoFactorToken": null,
        "unofficialServer": true,
        "UserDecryptionOptions": {
            "hasMasterPassword": true,
            "masterPasswordUnlock": {
                "kdf": kdf,
                "masterKeyEncryptedUserKey": u.akey,
                "masterKeyWrappedUserKey": u.akey,
                "salt": u.email,
                "containedKeyId": null
            },
            "object": "userDecryptionOptions"
        },
    });
    if let Some(r) = remember {
        v["TwoFactorToken"] = json!(r);
    }
    (StatusCode::OK, Json(v)).into_response()
}

fn two_factor_required() -> ApiError {
    ApiError {
        status: StatusCode::BAD_REQUEST,
        body: json!({
            "error": "invalid_grant",
            "error_description": "Two factor required.",
            "TwoFactorProviders": ["0"],
            "TwoFactorProviders2": {"0": null},
            "MasterPasswordPolicy": {"Object": "masterPasswordPolicy"}
        }),
    }
}

const WRONG: &str = "E-Mail oder Master-Passwort ist falsch.";

/// TOTP pruefen, inkl. Schutz vor Wiederverwendung: liefert den genutzten Zeitschritt.
pub fn verify_totp_step(secret_b32: &str, code: &str, last_step: i64) -> Option<i64> {
    let t = nrzpass_core::totp::Totp::parse(secret_b32)?;
    let code = code.trim().replace(' ', "");
    let now = (now_ms() / 1000) as u64;
    for s in [now.saturating_sub(t.period), now, now + t.period] {
        let step = (s / t.period) as i64;
        if step > last_step && nrzpass_core::crypto::ct_eq(t.code_at(s).as_bytes(), code.as_bytes()) {
            return Some(step);
        }
    }
    None
}

/// Fehlversuch zaehlen; ab 5 Fehlern wachsende Sperre (1 min, 2 min, … max. 1 h).
fn register_failure(u: &mut UserData, kind: &str, ip: &str, device: &str) {
    u.failed_logins += 1;
    if u.failed_logins >= MAX_FAILED {
        let mins = 1i64 << (u.failed_logins - MAX_FAILED).min(6);
        u.locked_until = now_ms() + mins.min(60) * 60 * 1000;
        log_event(u, "account_locked", Some(ip), Some(device));
    }
    log_event(u, kind, Some(ip), Some(device));
}

pub async fn token(State(st): State<St>, ClientIp(ip): ClientIp, Form(f): Form<HashMap<String, String>>) -> Result<Response, ApiError> {
    auth::limit_ip(&st, &ip)?;
    match form_get(&f, "grant_type").as_deref() {
        Some("password") => password_grant(&st, &ip, &f).await,
        Some("refresh_token") => refresh_grant(&st, &form_get(&f, "refresh_token").unwrap_or_default()).await,
        _ => Err(ApiError::grant("Nicht unterstuetzter grant_type.")),
    }
}

fn form_get(f: &HashMap<String, String>, k: &str) -> Option<String> {
    f.get(k).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

async fn password_grant(st: &St, ip: &str, f: &HashMap<String, String>) -> Result<Response, ApiError> {
    let get = |k: &str| form_get(f, k);
    let email = normalize_email(&get("username").unwrap_or_default());
    let client_hash = get("password").unwrap_or_default();
    let identifier = get("deviceIdentifier").filter(|d| d.len() <= 100).unwrap_or_else(new_id);
    let device_name: String = get("deviceName").unwrap_or_else(|| "Unbekanntes Geraet".into()).chars().take(80).collect();
    let device_type = get("deviceType").and_then(|d| d.parse::<i64>().ok()).unwrap_or(14);

    let Some(mut u) = st.store.find_by_email(&email).await else {
        // Gleiche Rechenzeit wie bei einem echten Konto
        auth::verify_password(client_hash, st.dummy_hash.clone()).await;
        st.diag.add(format!("token {} unbekanntes Konto", crate::diag::mask_email(&email)));
        return Err(ApiError::grant(WRONG));
    };
    if u.locked_until > now_ms() {
        let mins = ((u.locked_until - now_ms()) / 60_000) + 1;
        st.diag.add(format!("token {} gesperrt", crate::diag::mask_email(&email)));
        return Err(ApiError::too_many(&format!(
            "Zu viele Fehlversuche – das Konto ist noch {mins} Minute(n) gesperrt."
        )));
    }
    if client_hash.is_empty() || !auth::verify_password(client_hash.clone(), u.pw_hash.clone()).await {
        register_failure(&mut u, "login_failed", ip, &device_name);
        st.store.put(&u).await.map_err(ApiError::internal)?;
        st.diag.add(format!(
            "token {} falsches Passwort/Hash (laenge={}, kdf={}/{}/{mem:?}/{par:?})",
            crate::diag::mask_email(&email),
            client_hash.len(),
            u.kdf,
            u.kdf_iter,
            mem = u.kdf_mem,
            par = u.kdf_par
        ));
        return Err(ApiError::grant(WRONG));
    }

    let now = now_ms();
    // Automatische Migration/Umschluesselung: uebernommener Alt-Tresor bekommt jetzt den
    // aus dem Master-Passwort abgeleiteten Schluessel.
    if u.legacy_pending {
        let _gate = st.store.vault_gate().await;
        if let Err(e) = rekey_pending_vault(st, &mut u, &client_hash) {
            return Err(ApiError::internal(format!("Tresor-Migration: {e}")));
        }
    }

    let existing = u.devices.iter().position(|d| d.identifier == identifier);

    // Zwei-Faktor
    let mut remember_token = None;
    let mut totp_step = None;
    if let Some(sealed) = u.totp_secret.as_deref() {
        let token = get("twoFactorToken");
        let provider = get("twoFactorProvider").unwrap_or_else(|| "0".into());
        let Some(token) = token else {
            st.diag.add(format!("token {} TOTP noetig", crate::diag::mask_email(&email)));
            return Err(two_factor_required());
        };
        if provider == "5" {
            let ok = existing.is_some_and(|i| {
                let d = &u.devices[i];
                d.remember_hash
                    .as_deref()
                    .is_some_and(|h| nrzpass_core::crypto::ct_eq(h.as_bytes(), token_hash(&token).as_bytes()))
                    && d.remember_expires > now
            });
            if !ok {
                return Err(two_factor_required());
            }
        } else {
            let secret = st.keys.open(sealed, &u.id).ok_or_else(|| ApiError::internal("TOTP-Schluessel nicht lesbar"))?;
            let secret = String::from_utf8_lossy(&secret).to_string();
            match verify_totp_step(&secret, &token, u.totp_last_step) {
                Some(step) => totp_step = Some(step),
                None => {
                    register_failure(&mut u, "totp_failed", ip, &device_name);
                    st.store.put(&u).await.map_err(ApiError::internal)?;
                    return Err(ApiError::grant("Der Zwei-Faktor-Code ist falsch oder abgelaufen."));
                }
            }
            if get("twoFactorRemember").as_deref() == Some("1") {
                remember_token = Some(random_token());
            }
        }
    }

    u.failed_logins = 0;
    u.locked_until = 0;
    if let Some(step) = totp_step {
        u.totp_last_step = step;
    }

    let access = jwt_access_token(st, &u, now);
    let refresh = random_token();
    let device_id = match existing {
        Some(i) => {
            let d = &mut u.devices[i];
            d.name = device_name.clone();
            d.dtype = device_type;
            d.refresh_hash = Some(token_hash(&refresh));
            d.refresh_expires = now + REFRESH_TTL_MS;
            d.last_seen_ms = now;
            d.id.clone()
        }
        None => {
            let id = new_id();
            u.devices.push(Device {
                id: id.clone(),
                identifier,
                name: device_name.clone(),
                dtype: device_type,
                refresh_hash: Some(token_hash(&refresh)),
                refresh_expires: now + REFRESH_TTL_MS,
                remember_hash: None,
                remember_expires: 0,
                created_ms: now,
                last_seen_ms: now,
            });
            id
        }
    };
    if let Some(r) = remember_token.as_deref() {
        if let Some(d) = u.devices.iter_mut().find(|d| d.id == device_id) {
            d.remember_hash = Some(token_hash(r));
            d.remember_expires = now + REMEMBER_TTL_MS;
        }
    }
    u.access_tokens.retain(|t| t.expires >= now);
    u.old_refresh.retain(|t| t.expires >= now);
    u.access_tokens.push(AccessToken {
        hash: token_hash(&access),
        user_id: u.id.clone(),
        device_id: device_id.clone(),
        expires: now + ACCESS_TTL_MS,
    });
    log_event(&mut u, "login", Some(ip), Some(&device_name));
    st.store.put(&u).await.map_err(ApiError::internal)?;
    st.diag.add(format!("token {} ok (Geraet {}, {}", crate::diag::mask_email(&email), device_name, device_type));
    Ok(token_response(&u, &access, &refresh, remember_token))
}

/// Entfernt ein Geraet samt Tokens aus den Kontodaten.
pub fn revoke_device(u: &mut UserData, device_id: &str) {
    u.access_tokens.retain(|t| t.device_id != device_id);
    u.old_refresh.retain(|t| t.device_id != device_id);
    u.devices.retain(|d| d.id != device_id);
}

async fn refresh_grant(st: &St, refresh: &str) -> Result<Response, ApiError> {
    if refresh.is_empty() || refresh.len() > 200 {
        return Err(ApiError::grant("Ungueltiges Refresh-Token."));
    }
    let h = token_hash(refresh);
    let now = now_ms();
    let users = st.store.all().await;
    let found = users.iter().find_map(|u| {
        u.devices.iter().position(|d| d.refresh_hash.as_deref() == Some(h.as_str())).map(|i| (u.id.clone(), i))
    });
    let Some((uid, idx)) = found else {
        // Wiederverwendetes (bereits ersetztes) Token: Hinweis auf Diebstahl -> Geraet abmelden
        if let Some(mut owner) = users.iter().find(|u| u.old_refresh.iter().any(|o| o.hash == h)).cloned() {
            if let Some(old) = owner.old_refresh.iter().find(|o| o.hash == h).cloned() {
                if let Some(d) = owner.devices.iter().find(|d| d.id == old.device_id).cloned() {
                    log_event(&mut owner, "device_revoked", None, Some(&d.name));
                }
                revoke_device(&mut owner, &old.device_id);
                let _ = st.store.put(&owner).await;
            }
        }
        return Err(ApiError::grant("Ungueltiges Refresh-Token."));
    };
    let mut u = st.store.get(&uid).await.ok_or_else(|| ApiError::grant("Konto nicht gefunden."))?;
    let device_id = u.devices[idx].id.clone();
    if u.devices[idx].refresh_expires < now {
        revoke_device(&mut u, &device_id);
        let _ = st.store.put(&u).await;
        return Err(ApiError::grant("Die Sitzung ist abgelaufen – bitte neu anmelden."));
    }
    let access = jwt_access_token(&st, &u, now);
    let new_refresh = random_token();
    u.old_refresh.push(OldRefresh { hash: h, device_id: device_id.clone(), expires: now + REFRESH_TTL_MS });
    if let Some(d) = u.devices.iter_mut().find(|d| d.id == device_id) {
        d.refresh_hash = Some(token_hash(&new_refresh));
        d.refresh_expires = now + REFRESH_TTL_MS;
        d.last_seen_ms = now;
    }
    u.access_tokens.push(AccessToken {
        hash: token_hash(&access),
        user_id: u.id.clone(),
        device_id: device_id.clone(),
        expires: now + ACCESS_TTL_MS,
    });
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(token_response(&u, &access, &new_refresh, None))
}
