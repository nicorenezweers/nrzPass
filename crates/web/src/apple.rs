//! macOS-/iOS-App: nach jedem Abgleich den Tresor fuer die Autofill-Erweiterung freigeben
//! (Tauri-Befehle `autofill_share` / `autofill_clear` in crates/desktop/src/apple.rs).
//!
//! Uebergeben werden nur Server, E-Mail, Geraete-ID, Tokens und der Benutzerschluessel; die
//! verschluesselten Eintraege hat der Rust-Teil der App schon aus der `/api/sync`-Antwort. Dort
//! wird der Benutzerschluessel mit einem Schluessel aus dem Schluesselbund (Face ID / Touch ID)
//! verschluesselt in der App Group abgelegt – nie im Klartext.

use crate::env::{self, Platform};
use crate::state::{App, Phase};
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde_json::{json, Value};
use wasm_bindgen::JsCast;

/// Beobachtet Abgleich und Abmelden (nur in der App).
pub fn watch(app: App) {
    if env::platform() != Platform::Tauri {
        return;
    }
    Effect::new(move |prev: Option<(bool, Phase)>| {
        let syncing = app.syncing.get();
        let phase = app.phase.get();
        if let Some((was_syncing, was_phase)) = prev {
            if phase == Phase::Unlocked && was_syncing && !syncing {
                spawn_local(async move { share(app).await });
            }
            if phase == Phase::Setup && was_phase != Phase::Setup {
                spawn_local(async move {
                    let _ = env::tauri_invoke("autofill_clear", js_sys::Object::new().into()).await;
                });
            }
        }
        (syncing, phase)
    });
}

async fn share(app: App) {
    let (Some(s), Some(p)) = (app.session.get_untracked(), app.primary()) else { return };
    let args = json!({ "req": {
        "server": s.server,
        "email": s.email,
        "deviceId": s.device_id,
        "userKey": p.keys.user.to_b64().as_str(),
        "tokens": p.tokens,
    }});
    let Ok(v) = js_sys::JSON::parse(&args.to_string()) else { return };
    match env::tauri_invoke("autofill_share", v).await {
        Ok(r) => {
            let r: Value = js_sys::JSON::stringify(&r).ok().and_then(|s| serde_json::from_str(&String::from(s)).ok()).unwrap_or(Value::Null);
            for w in r["warnings"].as_array().into_iter().flatten().filter_map(Value::as_str) {
                web_sys_log(w);
            }
            // Passkeys, die die Erweiterung offline angelegt hat, sind jetzt hochgeladen
            if r["uploaded"].as_u64().unwrap_or(0) > 0 {
                app.toast("Passkeys aus dem Autofill übernommen");
                app.sync_all().await;
            }
        }
        // Ohne Erweiterung/Berechtigung (z. B. unsigniert) laeuft die App normal weiter
        Err(e) => web_sys_log(&e),
    }
}

fn web_sys_log(msg: &str) {
    let console = js_sys::Reflect::get(&js_sys::global(), &"console".into()).ok();
    if let Some(c) = console {
        if let Ok(f) = js_sys::Reflect::get(&c, &"info".into()) {
            if let Ok(f) = f.dyn_into::<js_sys::Function>() {
                let _ = f.call1(&c, &format!("nrzPass Autofill: {msg}").into());
            }
        }
    }
}
