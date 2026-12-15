//! Konto: Sync, Profil, Master-Passwort, Konto loeschen, Zwei-Faktor (TOTP).

use crate::auth::{self, log_event, Auth};
use crate::ciphers::{cipher_json, folder_json};
use crate::error::{ApiError, ApiResult};
use crate::identity::{is_enc, verify_totp_step};
use crate::store::UserData;
use crate::util::{iso, new_id, now_ms};
use crate::vaultfile;
use crate::St;
use axum::extract::State;
use axum::Json;
use nrzpass_core::api::{self, AuthenticatorRequest, ChangePasswordRequest, PasswordVerify};
use nrzpass_core::crypto::Kdf;
use serde_json::{json, Value};

fn profile_json(u: &UserData) -> Value {
    json!({
        "id": u.id,
        "name": u.name,
        "email": u.email,
        "emailVerified": true,
        "premium": true,
        "premiumFromOrganization": false,
        "premiumTrialEndDate": null,
        "masterPasswordHint": u.hint,
        "culture": "de-DE",
        "twoFactorEnabled": u.totp_secret.is_some(),
        "key": u.akey,
        "privateKey": u.private_key,
        "accountKeys": null,
        "securityStamp": u.security_stamp,
        "forcePasswordReset": false,
        "usesKeyConnector": false,
        "avatarColor": null,
        "creationDate": iso(u.created_ms),
        "verifyDevices": false,
        "organizations": [],
        "organizationsNew": [],
        "providers": [],
        "providerOrganizations": [],
        "userDecryptionOptions": {
            "hasMasterPassword": true,
            "masterPasswordUnlock": {
                "kdf": {
                    "kdfType": u.kdf,
                    "iterations": u.kdf_iter,
                    "memory": u.kdf_mem,
                    "parallelism": u.kdf_par
                },
                "masterKeyEncryptedUserKey": u.akey,
                "masterKeyWrappedUserKey": u.akey,
                "salt": u.email,
                "containedKeyId": null
            },
            "object": "userDecryptionOptions"
        },
        "object": "profile"
    })
}

pub async fn sync(State(st): State<St>, a: Auth) -> ApiResult<Json<Value>> {
    let _gate = st.store.vault_gate().await;
    let Some(mut u) = st.store.get(&a.user_id).await else { return Err(ApiError::unauthorized()) };
    let (_key, vault) = st.open_vault(&u).await?;
    let folders: Vec<Value> = vault.folders.iter().map(folder_json).collect();
    let ciphers: Vec<Value> = vault.ciphers.iter().map(cipher_json).collect();
    if let Some(d) = u.devices.iter_mut().find(|d| d.id == a.device_id) {
        d.last_seen_ms = now_ms();
    }
    drop(_gate);
    let _ = st.store.put(&u).await;
    Ok(Json(json!({
        "profile": profile_json(&u),
        "folders": folders,
        "ciphers": ciphers,
        "collections": [],
        "policies": [],
        "policiesNew": [],
        "sends": [],
        "domains": null,
        // Aktuelle Bitwarden-Clients (2026.x) lesen die Entschluesselungsdaten aus
        // /sync (userDecryption.masterPasswordUnlock) statt aus dem Profil.
        "userDecryption": {
            "masterPasswordUnlock": {
                "kdf": {
                    "kdfType": u.kdf,
                    "iterations": u.kdf_iter,
                    "memory": u.kdf_mem,
                    "parallelism": u.kdf_par
                },
                "masterKeyEncryptedUserKey": u.akey,
                "salt": u.email
            },
            "v2UpgradeToken": null
        },
        "object": "sync"
    })))
}

pub async fn profile(State(st): State<St>, a: Auth) -> ApiResult<Json<Value>> {
    let u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    Ok(Json(profile_json(&u)))
}

pub async fn update_profile(State(st): State<St>, a: Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let body = api::normalize_keys(body);
    let name: Option<String> = body.get("name").and_then(Value::as_str).map(|n| n.trim().chars().take(100).collect());
    let hint: Option<String> = body.get("masterPasswordHint").and_then(Value::as_str).map(|n| n.trim().chars().take(200).collect());
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    if name.is_some() {
        u.name = name;
    }
    if body.get("masterPasswordHint").is_some() {
        u.hint = hint.filter(|h| !h.is_empty());
    }
    u.revision_ms = now_ms();
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(profile_json(&u)))
}

pub async fn revision_date(State(st): State<St>, a: Auth) -> ApiResult<Json<Value>> {
    let u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    Ok(Json(json!(u.revision_ms)))
}

pub fn bump_revision(u: &mut UserData) {
    u.revision_ms = now_ms();
}

fn lenient<T: serde::de::DeserializeOwned>(v: Value) -> ApiResult<T> {
    api::from_value_lenient(v).map_err(|e| ApiError::bad(&format!("Ungueltige Anfrage: {e}")))
}

pub async fn change_password(State(st): State<St>, a: Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    auth::limit_ip(&st, &a.ip)?;
    let req: ChangePasswordRequest = lenient(body)?;
    auth::check_user_password(&st, &a.user_id, &req.master_password_hash).await?;
    if !is_enc(&req.key) {
        return Err(ApiError::bad("Ungueltiger Kontoschluessel."));
    }
    let kdf = match req.kdf {
        Some(k) => Some(
            Kdf::from_api(k, req.kdf_iterations, req.kdf_memory, req.kdf_parallelism).map_err(|e| ApiError::bad(&e.to_string()))?,
        ),
        None => None,
    };
    let new_hash = auth::hash_password_async(req.new_master_password_hash.clone()).await?;
    let _gate = st.store.vault_gate().await;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    // Tresor mit neuem Passwort-Schluessel neu verschluesseln.
    let old_key = vaultfile::open_key(&st.keys, u.kdbx_key.as_deref().unwrap_or(""), &u.id)
        .ok_or_else(|| ApiError::internal("Tresor-Schluessel nicht lesbar"))?;
    let path = st.store.vault_path(&u.id);
    let data = if path.exists() { vaultfile::load(&path, &old_key).map_err(ApiError::internal)? } else { vaultfile::VaultData::default() };
    let new_salt = vaultfile::random_salt();
    u.kdbx_salt = new_salt;
    let new_key = vaultfile::derive_key_b64(&req.new_master_password_hash, &u.kdbx_salt);
    vaultfile::save(&path, &new_key, &data).map_err(ApiError::internal)?;
    u.kdbx_key = Some(vaultfile::seal_key(&st.keys, &new_key, &u.id));
    u.legacy_pending = false;
    u.pw_hash = new_hash;
    u.akey = req.key;
    u.security_stamp = new_id();
    u.revision_ms = now_ms();
    if let Some(hint) = req.master_password_hint {
        let hint: String = hint.trim().chars().take(200).collect();
        u.hint = (!hint.is_empty()).then_some(hint);
    }
    if let Some(k) = kdf {
        u.kdf = k.kind();
        u.kdf_iter = k.iterations();
        u.kdf_mem = k.memory();
        u.kdf_par = k.parallelism();
    }
    // Alle Geraete abmelden – auch dieses
    u.devices.clear();
    u.access_tokens.clear();
    u.old_refresh.clear();
    log_event(&mut u, "password_changed", Some(&a.ip), None);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(json!({})))
}

pub async fn verify_password(State(st): State<St>, a: Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    auth::limit_ip(&st, &a.ip)?;
    let req: PasswordVerify = lenient(body)?;
    auth::check_user_password(&st, &a.user_id, &req.master_password_hash).await?;
    Ok(Json(json!({})))
}

pub async fn delete_account(State(st): State<St>, a: Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    auth::limit_ip(&st, &a.ip)?;
    let req: PasswordVerify = lenient(body)?;
    auth::check_user_password(&st, &a.user_id, &req.master_password_hash).await?;
    let _gate = st.store.vault_gate().await;
    st.store.remove(&a.user_id).await.map_err(ApiError::internal)?;
    Ok(Json(json!({})))
}

// ---------------------------------------------------------------------------------------------
// Zwei-Faktor (Authenticator-App, TOTP)
// ---------------------------------------------------------------------------------------------

pub async fn two_factor_list(State(st): State<St>, a: Auth) -> ApiResult<Json<Value>> {
    let u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let enabled = u.totp_secret.is_some();
    Ok(Json(json!({
        "data": [{"enabled": enabled, "type": 0, "object": "twoFactorProvider"}],
        "continuationToken": null,
        "object": "list"
    })))
}

pub async fn get_authenticator(State(st): State<St>, a: Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    auth::limit_ip(&st, &a.ip)?;
    let req: PasswordVerify = lenient(body)?;
    auth::check_user_password(&st, &a.user_id, &req.master_password_hash).await?;
    let u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let (enabled, key) = match u.totp_secret.as_deref().and_then(|s| st.keys.open(s, &a.user_id)) {
        Some(k) => (true, String::from_utf8_lossy(&k).to_string()),
        None => (false, nrzpass_core::totp::new_secret()),
    };
    Ok(Json(json!({"enabled": enabled, "key": key, "object": "twoFactorAuthenticator"})))
}

pub async fn enable_authenticator(State(st): State<St>, a: Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    auth::limit_ip(&st, &a.ip)?;
    let req: AuthenticatorRequest = lenient(body)?;
    auth::check_user_password(&st, &a.user_id, &req.master_password_hash).await?;
    let key = req.key.trim().replace(' ', "").to_uppercase();
    if nrzpass_core::totp::base32_decode(&key).map(|k| k.len() < 10).unwrap_or(true) {
        return Err(ApiError::bad("Ungueltiger Authenticator-Schluessel."));
    }
    let step = verify_totp_step(&key, &req.token, 0).ok_or_else(|| ApiError::bad("Der Code stimmt nicht. Uhrzeit des Handys pruefen und erneut versuchen."))?;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    u.totp_secret = Some(st.keys.seal(key.as_bytes(), &a.user_id));
    u.totp_last_step = step;
    u.revision_ms = now_ms();
    for d in &mut u.devices {
        d.remember_hash = None;
        d.remember_expires = 0;
    }
    log_event(&mut u, "totp_enabled", Some(&a.ip), None);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(json!({"enabled": true, "key": key, "object": "twoFactorAuthenticator"})))
}

pub async fn disable_two_factor(State(st): State<St>, a: Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    auth::limit_ip(&st, &a.ip)?;
    let req: PasswordVerify = lenient(body)?;
    auth::check_user_password(&st, &a.user_id, &req.master_password_hash).await?;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    u.totp_secret = None;
    u.totp_last_step = 0;
    u.revision_ms = now_ms();
    for d in &mut u.devices {
        d.remember_hash = None;
        d.remember_expires = 0;
    }
    log_event(&mut u, "totp_disabled", Some(&a.ip), None);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(json!({"enabled": false, "type": 0, "object": "twoFactorProvider"})))
}
