//! Endpunkte, die die offiziellen Bitwarden-Apps (iOS/Android) nach dem Login aufrufen.
//!
//! nrzPass hat weder Push-Benachrichtigungen, Login-Anfragen ("Mit Geraet anmelden") noch
//! Notfallzugriff. Die Apps behandeln Fehler dieser Aufrufe aber teils als Abbruch oder
//! zeigen Fehlermeldungen; deshalb antworten wir wie ein Bitwarden-Server ohne solche Daten.

use crate::auth::Auth;
use crate::error::{ApiError, ApiResult};
use crate::store::Device;
use crate::util::iso;
use crate::St;
use axum::extract::{Path, State};
use axum::Json;
use serde_json::{json, Value};

fn list(data: Vec<Value>) -> Json<Value> {
    Json(json!({"data": data, "continuationToken": null, "object": "list"}))
}

fn device_json(d: &Device) -> Value {
    json!({
        "id": d.id,
        "name": d.name,
        "type": d.dtype,
        "identifier": d.identifier,
        "creationDate": iso(d.created_ms),
        "revisionDate": iso(d.last_seen_ms),
        "lastActivityDate": iso(d.last_seen_ms),
        "isTrusted": false,
        "encryptedUserKey": null,
        "encryptedPublicKey": null,
        "devicePendingAuthRequest": null,
        "object": "device"
    })
}

/// `GET /api/devices`: eigene Geraete.
pub async fn devices(State(st): State<St>, a: Auth) -> ApiResult<Json<Value>> {
    let u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    Ok(list(u.devices.iter().map(device_json).collect()))
}

/// `GET /api/devices/identifier/{identifier}`: ein Geraet anhand der Client-Kennung.
pub async fn device_by_identifier(State(st): State<St>, a: Auth, Path(ident): Path<String>) -> ApiResult<Json<Value>> {
    let u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let d = u.devices.iter().find(|d| d.identifier == ident).ok_or_else(ApiError::not_found)?;
    Ok(Json(device_json(d)))
}

/// Push-Token, Web-Push und Token-Loeschen: nrzPass verschickt keine Push-Nachrichten,
/// die Apps synchronisieren stattdessen beim Oeffnen bzw. per Pull-to-Refresh.
pub async fn push_ok(_a: Auth) -> Json<Value> {
    Json(json!({}))
}

/// Liste ohne Eintraege, nur fuer angemeldete Clients
/// (Login-Anfragen, Notfallzugriff).
pub async fn empty_authed_list(_a: Auth) -> Json<Value> {
    list(Vec::new())
}

/// `POST /api/accounts/password-hint`: nrzPass verschickt keine E-Mails. Wie Bitwarden
/// antworten wir immer gleich, damit sich nicht herausfinden laesst, welche Konten existieren.
pub async fn password_hint() -> Json<Value> {
    Json(json!({}))
}
