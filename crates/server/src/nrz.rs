//! nrzPass-Erweiterungen: Serverinfo, verknuepfte Konten (Vaultwarden), Sicherheitsprotokoll,
//! Geraete, Vaultwarden-Proxy und Downloads (macOS-App, Browser-Erweiterung).

use crate::auth::log_event;
use crate::auth::Auth;
use crate::error::{ApiError, ApiResult};
use crate::identity::{is_enc, revoke_device as revoke};
use crate::store::Linked;
use crate::util::{iso, new_id, now_ms, valid_id};
use crate::St;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::StreamExt;
use nrzpass_core::api::{self, LinkedAccountRequest, ServerInfo};
use serde_json::{json, Value};

pub async fn info(State(st): State<St>) -> ApiResult<Json<ServerInfo>> {
    let users = st.store.count().await;
    Ok(Json(ServerInfo {
        name: "nrzPass".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        signups_allowed: users == 0 || st.cfg.signups_allowed,
        has_users: users > 0,
        recent: st.diag.snapshot(),
        tls_port: st.tls_port,
        tls_names: st.tls_names.clone(),
    }))
}

/// Zertifikat der lokalen nrzPass-CA (PEM). Wird auf dem Telefon installiert und dort unter
/// "Informationen -> Zertifikatsvertrauen" voll vertraut, damit die Bitwarden-App HTTPS nutzen kann.
pub async fn ca_crt(State(st): State<St>) -> Response {
    match st.tls_ca_pem.as_deref() {
        Some(pem) => (
            [
                (header::CONTENT_TYPE, "application/x-x509-ca-cert"),
                (header::CONTENT_DISPOSITION, "inline; filename=\"nrzpass-ca.crt\""),
            ],
            pem.to_string(),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "HTTPS ist auf diesem Server nicht aktiv.").into_response(),
    }
}

/// Apple-Konfigurationsprofil mit derselben CA zum direkten Installieren auf iPhone/iPad.
pub async fn ca_mobileconfig(State(st): State<St>) -> Response {
    match st.tls_ca_der.as_deref() {
        Some(der) => (
            [
                (header::CONTENT_TYPE, "application/x-apple-aspen-config"),
                (header::CONTENT_DISPOSITION, "inline; filename=\"nrzpass-ca.mobileconfig\""),
            ],
            crate::tls::mobileconfig(der, &new_id(), &new_id()),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, "HTTPS ist auf diesem Server nicht aktiv.").into_response(),
    }
}

// ---------------------------------------------------------------------------------------------
// Verknuepfte Konten
// ---------------------------------------------------------------------------------------------

fn linked_json(l: &Linked) -> Value {
    json!({"id": l.id, "data": l.data, "revisionDate": iso(l.revision_ms)})
}

fn linked_data(body: Value) -> ApiResult<String> {
    let req: LinkedAccountRequest = api::from_value_lenient(body).map_err(|_| ApiError::bad("data fehlt."))?;
    if !is_enc(&req.data) || req.data.len() > 64 * 1024 {
        return Err(ApiError::bad("data muss verschluesselt sein."));
    }
    Ok(req.data)
}

pub async fn list_linked(State(st): State<St>, a: Auth) -> ApiResult<Json<Vec<Value>>> {
    let u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    Ok(Json(u.linked.iter().map(linked_json).collect()))
}

pub async fn create_linked(State(st): State<St>, a: Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let data = linked_data(body)?;
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    if u.linked.len() >= 50 {
        return Err(ApiError::bad("Zu viele verknuepfte Konten."));
    }
    let id = new_id();
    let now = now_ms();
    let l = Linked { id: id.clone(), data, revision_ms: now };
    let out = linked_json(&l);
    u.linked.push(l);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(out))
}

pub async fn update_linked(State(st): State<St>, a: Auth, Path(id): Path<String>, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    let data = linked_data(body)?;
    if !valid_id(&id) {
        return Err(ApiError::not_found());
    }
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let now = now_ms();
    let l = u.linked.iter_mut().find(|l| l.id == id).ok_or_else(ApiError::not_found)?;
    l.data = data;
    l.revision_ms = now;
    let out = linked_json(l);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(out))
}

pub async fn delete_linked(State(st): State<St>, a: Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let Some(pos) = u.linked.iter().position(|l| l.id == id) else {
        return Err(ApiError::not_found());
    };
    u.linked.remove(pos);
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(json!({})))
}

// ---------------------------------------------------------------------------------------------
// Sicherheitsprotokoll und Geraete
// ---------------------------------------------------------------------------------------------

pub async fn events(State(st): State<St>, a: Auth) -> ApiResult<Json<Vec<Value>>> {
    let u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let mut list: Vec<_> = u.events.iter().collect();
    list.sort_by(|a, b| b.at_ms.cmp(&a.at_ms));
    list.truncate(200);
    Ok(Json(
        list.iter()
            .map(|e| json!({"kind": e.kind, "ip": e.ip, "device": e.device, "date": iso(e.at_ms)}))
            .collect(),
    ))
}

pub async fn devices(State(st): State<St>, a: Auth) -> ApiResult<Json<Vec<Value>>> {
    let u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let mut list: Vec<_> = u.devices.iter().collect();
    list.sort_by(|a, b| b.last_seen_ms.cmp(&a.last_seen_ms));
    Ok(Json(
        list.iter()
            .map(|d| {
                json!({
                    "id": d.id,
                    "name": d.name,
                    "deviceType": d.dtype,
                    "created": iso(d.created_ms),
                    "lastSeen": iso(d.last_seen_ms),
                    "current": d.id == a.device_id,
                })
            })
            .collect(),
    ))
}

pub async fn revoke_device(State(st): State<St>, a: Auth, Path(id): Path<String>) -> ApiResult<Json<Value>> {
    let mut u = st.store.get(&a.user_id).await.ok_or_else(ApiError::unauthorized)?;
    let name = u.devices.iter().find(|d| d.id == id).map(|d| d.name.clone()).ok_or_else(ApiError::not_found)?;
    revoke(&mut u, &id);
    log_event(&mut u, "device_revoked", Some(&a.ip), Some(&name));
    st.store.put(&u).await.map_err(ApiError::internal)?;
    Ok(Json(json!({})))
}

// ---------------------------------------------------------------------------------------------
// Proxy zu Vaultwarden/Bitwarden (Vaultwarden erlaubt kein CORS fuer fremde Webseiten)
// ---------------------------------------------------------------------------------------------

const PROXY_HEADERS: &[&str] = &[
    "authorization", "content-type", "accept", "device-type", "bitwarden-client-name", "bitwarden-client-version", "auth-email",
];
const PROXY_MAX: usize = 20 * 1024 * 1024;

/// Erlaubt nur Bitwarden-API-Pfade auf http/https und keine Link-Local-/Metadaten-Adressen.
pub fn proxy_url_allowed(raw: &str) -> Result<url::Url, &'static str> {
    let u = url::Url::parse(raw).map_err(|_| "Ungueltige Adresse.")?;
    if u.scheme() != "https" && u.scheme() != "http" {
        return Err("Nur http und https sind erlaubt.");
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Err("Zugangsdaten in der Adresse sind nicht erlaubt.");
    }
    let path = u.path();
    if !(path.contains("/identity/") || path.contains("/api/") || path.ends_with("/alive")) {
        return Err("Nur Bitwarden-API-Pfade (/api/, /identity/) sind erlaubt.");
    }
    match u.host() {
        None => return Err("Host fehlt."),
        Some(url::Host::Ipv4(ip)) if ip.is_link_local() || ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() => {
            return Err("Diese Adresse ist nicht erlaubt.")
        }
        Some(url::Host::Ipv6(ip)) if ip.is_unspecified() || ip.is_multicast() || (ip.segments()[0] & 0xffc0) == 0xfe80 => {
            return Err("Diese Adresse ist nicht erlaubt.")
        }
        Some(url::Host::Domain(d)) if d.eq_ignore_ascii_case("metadata.google.internal") => return Err("Diese Adresse ist nicht erlaubt."),
        _ => {}
    }
    Ok(u)
}

pub async fn proxy(State(st): State<St>, a: Auth, Json(body): Json<Value>) -> ApiResult<Json<Value>> {
    if !st.cfg.proxy_enabled {
        return Err(ApiError::forbidden("Der Proxy ist auf diesem Server ausgeschaltet."));
    }
    if !st.proxy_limit.check(&a.user_id) {
        return Err(ApiError::too_many("Zu viele Proxy-Anfragen."));
    }
    let url = proxy_url_allowed(body.get("url").and_then(Value::as_str).unwrap_or("")).map_err(ApiError::bad)?;
    let method = match body.get("method").and_then(Value::as_str).unwrap_or("GET").to_uppercase().as_str() {
        "GET" => Method::GET,
        "POST" => Method::POST,
        "PUT" => Method::PUT,
        "DELETE" => Method::DELETE,
        _ => return Err(ApiError::bad("Methode nicht erlaubt.")),
    };
    let mut headers = reqwest::header::HeaderMap::new();
    if let Some(Value::Object(h)) = body.get("headers") {
        for (k, v) in h {
            let lk = k.to_lowercase();
            if !PROXY_HEADERS.contains(&lk.as_str()) {
                continue;
            }
            if let (Ok(n), Some(Ok(v))) = (HeaderName::from_bytes(lk.as_bytes()), v.as_str().map(HeaderValue::from_str)) {
                headers.insert(n, v);
            }
        }
    }
    let mut req = st.http.request(method, url).headers(headers);
    if let Some(b) = body.get("body").and_then(Value::as_str) {
        req = req.body(b.to_string());
    }
    let resp = req.send().await.map_err(|e| {
        ApiError::new(StatusCode::BAD_GATEWAY, &format!("Server nicht erreichbar: {}", e.without_url()))
    })?;
    let status = resp.status().as_u16();
    let mut buf = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|_| ApiError::new(StatusCode::BAD_GATEWAY, "Antwort abgebrochen."))?;
        if buf.len() + chunk.len() > PROXY_MAX {
            return Err(ApiError::new(StatusCode::BAD_GATEWAY, "Antwort ist zu gross."));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(Json(json!({"status": status, "body": String::from_utf8_lossy(&buf)})))
}

// ---------------------------------------------------------------------------------------------
// Downloads
// ---------------------------------------------------------------------------------------------

fn safe_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 120
        && !n.starts_with('.')
        && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

pub async fn list_downloads(State(st): State<St>) -> ApiResult<Json<Vec<Value>>> {
    let mut out = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(&st.cfg.download_dir).await {
        while let Ok(Some(e)) = rd.next_entry().await {
            let name = e.file_name().to_string_lossy().to_string();
            if !safe_name(&name) {
                continue;
            }
            if let Ok(m) = e.metadata().await {
                if m.is_file() {
                    out.push(json!({"name": name, "size": m.len()}));
                }
            }
        }
    }
    out.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(Json(out))
}

pub async fn download(State(st): State<St>, Path(file): Path<String>) -> Response {
    if !safe_name(&file) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let path = st.cfg.download_dir.join(&file);
    let Ok(f) = tokio::fs::File::open(&path).await else { return StatusCode::NOT_FOUND.into_response() };
    let Ok(meta) = f.metadata().await else { return StatusCode::NOT_FOUND.into_response() };
    if !meta.is_file() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let mime = mime_guess::from_path(&path).first_or_octet_stream();
    let mut h = HeaderMap::new();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_str(mime.as_ref()).unwrap_or(HeaderValue::from_static("application/octet-stream")));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(meta.len()));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{file}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    (h, Body::from_stream(tokio_util::io::ReaderStream::new(f))).into_response()
}
