//! Zeit, Zufall, Hilfsantworten.

use crate::St;
use axum::extract::{Query, State};
use axum::Json;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use nrzpass_core::crypto::normalize_email;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

pub const SERVER_VERSION: &str = "2026.12.0";

pub fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// ISO-8601 mit Millisekunden in UTC, wie Bitwarden.
pub fn iso(ms: i64) -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(ms)
        .unwrap_or_default()
        .format("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

pub fn parse_iso_ms(s: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(s).ok().map(|d| d.timestamp_millis())
}

/// Zufaelliges Token (32 Byte, Base64url).
pub fn random_token() -> String {
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    B64URL.encode(b)
}

/// Tokens werden nur als SHA-256 gespeichert.
pub fn token_hash(t: &str) -> String {
    Sha256::digest(t.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

pub fn valid_id(s: &str) -> bool {
    uuid::Uuid::parse_str(s).is_ok()
}

pub async fn alive() -> Json<Value> {
    Json(json!(iso(now_ms())))
}

pub async fn version() -> Json<Value> {
    Json(json!(SERVER_VERSION))
}

pub async fn bw_config() -> Json<Value> {
    Json(json!({
        "version": SERVER_VERSION,
        "gitHash": "nrzpass",
        // Wie der offizielle Bitwarden-Server: null. Clients behandeln Server nur dann
        // als offiziell und zeigen bei Loginfehlern die echte Meldung statt
        // "This is not a recognized Bitwarden server".
        "server": null,
        "environment": {"vault": null, "api": null, "identity": null, "notifications": null, "sso": null},
        "featureStates": {},
        "object": "config"
    }))
}

/// Bitwarden-Clients fragen vor dem Login, ob das Geraet bekannt ist.
/// Aeltere Clients senden `?email=&deviceIdentifier=`, neuere die Header `X-Request-Email`
/// (Base64url) und `X-Device-Identifier`.
pub async fn knowndevice(
    State(st): State<St>,
    headers: axum::http::HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Json<bool> {
    let header = |k: &str| headers.get(k).and_then(|v| v.to_str().ok()).map(str::trim).filter(|v| !v.is_empty());
    let header_email = header("x-request-email")
        .and_then(|e| B64URL.decode(e.trim_end_matches('=')).ok())
        .and_then(|b| String::from_utf8(b).ok());
    let email = normalize_email(header_email.as_deref().or(q.get("email").map(String::as_str)).unwrap_or(""));
    let ident = header("x-device-identifier").or(q.get("deviceIdentifier").map(String::as_str)).unwrap_or("");
    if email.is_empty() || ident.is_empty() {
        return Json(false);
    }
    let known = match st.store.find_by_email(&email).await {
        Some(u) => u.devices.iter().any(|d| d.identifier == ident),
        None => false,
    };
    Json(known)
}

pub async fn domains() -> Json<Value> {
    Json(json!({"equivalentDomains": [], "globalEquivalentDomains": [], "object": "domains"}))
}

pub async fn empty_list() -> Json<Value> {
    Json(json!({"data": [], "continuationToken": null, "object": "list"}))
}
