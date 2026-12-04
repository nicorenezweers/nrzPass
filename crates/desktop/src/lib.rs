//! nrzPass fuer macOS und iOS: Tauri-Huelle um den Web-Tresor (dist/web, lokal gebuendelt – es
//! wird kein Code aus dem Netz geladen). Der Rust-Teil uebernimmt nur, was der Webview nicht darf:
//! HTTP zu beliebigen nrzPass-/Vaultwarden-Servern (ohne CORS), Zwischenablage, Speichern-Dialog
//! und Links im Standardbrowser. Ver- und Entschluesselung passiert weiterhin im WASM-Client.
//!
//! Auf Apple-Plattformen gibt die App den (verschluesselten) Tresor zusaetzlich fuer die
//! Autofill-Erweiterung frei, siehe [`apple`].

use serde::{Deserialize, Serialize};
use std::time::Duration;
#[cfg(desktop)]
use tauri::Manager;
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_opener::OpenerExt;
#[cfg(desktop)]
use tauri_plugin_updater::UpdaterExt;

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod apple;

const MAX_BODY: usize = 20 * 1024 * 1024;

#[derive(Deserialize)]
struct HttpReq {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Option<String>,
}

#[derive(Serialize)]
struct HttpResp {
    status: u16,
    body: String,
}

/// Nur Header, die die Bitwarden-API braucht.
const ALLOWED_HEADERS: &[&str] = &[
    "accept", "authorization", "content-type", "device-type", "bitwarden-client-name", "bitwarden-client-version", "auth-email",
];

#[tauri::command]
async fn http_request(state: tauri::State<'_, reqwest::Client>, req: HttpReq) -> Result<HttpResp, String> {
    let url = url::Url::parse(&req.url).map_err(|_| "Ungültige Adresse".to_string())?;
    if !matches!(url.scheme(), "https" | "http") {
        return Err("Nur http:// und https:// sind erlaubt".into());
    }
    let path = url.path();
    if !(path.contains("/api/") || path.contains("/identity/") || path.ends_with("/alive")) {
        return Err("Nur Aufrufe der Bitwarden-API sind erlaubt".into());
    }
    let method = match req.method.as_str() {
        "GET" => reqwest::Method::GET,
        "POST" => reqwest::Method::POST,
        "PUT" => reqwest::Method::PUT,
        "DELETE" => reqwest::Method::DELETE,
        _ => return Err("Methode nicht erlaubt".into()),
    };
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let mut req = req;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    let watched = apple::before_request(&url, &mut req.body);
    let mut rb = state.request(method, url.clone());
    for (k, v) in &req.headers {
        if ALLOWED_HEADERS.contains(&k.to_ascii_lowercase().as_str()) {
            rb = rb.header(k, v);
        }
    }
    if let Some(b) = req.body {
        rb = rb.body(b);
    }
    let resp = rb.send().await.map_err(|e| {
        if e.is_timeout() { "Zeitüberschreitung".to_string() } else { "Server nicht erreichbar (Adresse, Netzwerk oder Zertifikat prüfen)".to_string() }
    })?;
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() > MAX_BODY {
        return Err("Antwort zu groß".into());
    }
    let body = String::from_utf8_lossy(&bytes).into_owned();
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    if (200..300).contains(&status) {
        apple::after_response(watched, &url, &body);
    }
    Ok(HttpResp { status, body })
}

#[tauri::command]
fn clipboard_write(app: tauri::AppHandle, text: String) -> Result<(), String> {
    app.clipboard().write_text(text).map_err(|e| e.to_string())
}

#[tauri::command]
async fn save_file(app: tauri::AppHandle, name: String, contents: String) -> Result<(), String> {
    let path = app
        .dialog()
        .file()
        .set_file_name(&name)
        .add_filter("JSON", &["json"])
        .blocking_save_file()
        .ok_or("Abgebrochen")?;
    let path = path.into_path().map_err(|e| e.to_string())?;
    std::fs::write(&path, contents).map_err(|e| e.to_string())?;
    // Exporte nur fuer den eigenen Benutzer lesbar
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[tauri::command]
fn open_url(app: tauri::AppHandle, url: String) -> Result<(), String> {
    let u = url::Url::parse(&url).map_err(|_| "Ungültige Adresse".to_string())?;
    if !matches!(u.scheme(), "https" | "http") {
        return Err("Nur Webadressen".into());
    }
    app.opener().open_url(u.as_str(), None::<&str>).map_err(|e| e.to_string())
}

#[cfg(desktop)]
#[derive(Serialize)]
struct UpdateInfo {
    current: String,
    available: bool,
    version: Option<String>,
    notes: Option<String>,
    date: Option<String>,
}

/// Fragt nrzGit nach einer neueren Version (latest.json auf dem Zweig `umbrel`).
/// Die Pakete sind mit dem nrzPass-Schluessel (minisign) signiert; ohne gueltige Signatur
/// installiert die App nichts – deshalb ist auch http:// im Heimnetz unbedenklich.
#[cfg(desktop)]
#[tauri::command]
async fn update_check(app: tauri::AppHandle) -> Result<UpdateInfo, String> {
    let current = app.package_info().version.to_string();
    let update = app.updater().map_err(|e| e.to_string())?.check().await.map_err(|e| format!("nrzGit nicht erreichbar: {e}"))?;
    Ok(match update {
        Some(u) => UpdateInfo { current, available: true, version: Some(u.version.clone()), notes: u.body.clone(), date: u.date.map(|d| d.to_string()) },
        None => UpdateInfo { current, available: false, version: None, notes: None, date: None },
    })
}

/// Laedt das Update, prueft die Signatur, ersetzt die App und startet neu.
#[cfg(desktop)]
#[tauri::command]
async fn update_install(app: tauri::AppHandle) -> Result<(), String> {
    let update = app
        .updater()
        .map_err(|e| e.to_string())?
        .check()
        .await
        .map_err(|e| format!("nrzGit nicht erreichbar: {e}"))?
        .ok_or("Kein Update verfügbar")?;
    update.download_and_install(|_, _| {}, || {}).await.map_err(|e| format!("Update fehlgeschlagen: {e}"))?;
    app.restart();
}

/// Mobil gibt es keine Selbst-Updates (App Store / TestFlight).
#[cfg(mobile)]
#[tauri::command]
async fn update_check(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    Ok(serde_json::json!({ "current": app.package_info().version.to_string(), "available": false }))
}

#[cfg(mobile)]
#[tauri::command]
async fn update_install() -> Result<(), String> {
    Err("Updates kommen auf iOS über den App Store bzw. TestFlight".into())
}

/// Auf Plattformen ohne Autofill-Erweiterung: nichts freizugeben.
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
#[tauri::command]
async fn autofill_share() -> Result<(), String> {
    Err("Autofill gibt es nur auf macOS und iOS".into())
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
#[tauri::command]
async fn autofill_clear() -> Result<(), String> {
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
use apple::{autofill_clear, autofill_share};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    // rustls mit aws-lc-rs: bietet zuerst den hybriden Post-Quanten-Schluesselaustausch
    // X25519MLKEM768 an (Schutz gegen "harvest now, decrypt later"), sonst X25519.
    // Muss vor dem ersten HTTP-Client laufen; ein Fehler heisst nur "schon installiert".
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(30))
        .connect_timeout(Duration::from_secs(10))
        .user_agent(if cfg!(target_os = "ios") { concat!("nrzPass-iOS/", env!("CARGO_PKG_VERSION")) } else { concat!("nrzPass-macOS/", env!("CARGO_PKG_VERSION")) })
        .https_only(false)
        .build()
        .expect("HTTP-Client");

    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_opener::init());
    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_updater::Builder::new().build());
    builder
        .manage(client)
        .invoke_handler(tauri::generate_handler![
            http_request, clipboard_write, save_file, open_url, update_check, update_install, autofill_share, autofill_clear
        ])
        .setup(|_app| {
            #[cfg(desktop)]
            if let Some(w) = _app.get_webview_window("main") {
                // Kein Bildschirmfoto / keine Bildschirmfreigabe des Tresors
                let _ = w.set_content_protected(true);
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("nrzPass konnte nicht starten");
}
