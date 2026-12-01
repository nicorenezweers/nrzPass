//! Passkeys im Inhaltsskript: Bruecke zwischen `webauthn.js` (Welt der Seite) und dem
//! Hintergrund-Dienst, dazu der Bestaetigungsdialog im geschlossenen Shadow-DOM.
//!
//! Ablauf: Seite ruft `navigator.credentials.create/get` -> `webauthn.js` schickt die Optionen per
//! `postMessage` -> hier an den Hintergrund (prueft Herkunft anhand `sender.url`) -> Dialog ->
//! erst nach einem echten Klick (`isTrusted`) signiert der Hintergrund -> Antwort an die Seite.
//! Bei `mediation: "conditional"` erscheinen die Passkeys stattdessen im Vorschlags-Dropdown.

use super::{bar_text, el, hide_bar, listen, logo, spawn, ui, win, Row};
use crate::ext;
use serde_json::{json, Value};
use std::cell::RefCell;
use wasm_bindgen::prelude::*;
use wasm_bindgen::JsCast;

/// Offene Anfrage der Seite.
#[derive(Clone)]
struct Req {
    id: String,
    kind: String,
    options: Value,
    mediation: String,
    /// Ziel fuer neue Passkeys: `None` = neuer Eintrag.
    target: Option<String>,
    items: Vec<Value>,
}

thread_local! {
    /// Modaler Dialog (create / get mit Auswahl)
    static MODAL: RefCell<Option<Req>> = const { RefCell::new(None) };
    /// Bedingte Anmeldung (Passkeys im Dropdown)
    static COND: RefCell<Option<Req>> = const { RefCell::new(None) };
}

pub fn start() {
    let w: web_sys::EventTarget = win().into();
    listen(&w, "message", false, |e| {
        let Some(m) = e.dyn_ref::<web_sys::MessageEvent>() else { return };
        // Nur Nachrichten aus diesem Fenster (webauthn.js), nicht aus anderen Frames
        if m.source().map(JsValue::from) != Some(JsValue::from(win())) {
            return;
        }
        let d = ext::from_js(&m.data());
        match d["nrzpass"].as_str() {
            Some("pk-req") => on_request(&d),
            Some("pk-cancel") => on_cancel(d["id"].as_str().unwrap_or("")),
            _ => {}
        }
    });
    // webauthn.js schickt Anfragen, die vor dem Start kamen, erneut
    let origin = win().location().origin().unwrap_or_default();
    let target = if origin.is_empty() || origin == "null" { "*".to_string() } else { origin };
    let _ = win().post_message(&ext::to_js(&json!({ "nrzpass": "pk-ready" })), &target);
}

fn reply(id: &str, mut v: Value) {
    v["nrzpass"] = json!("pk-res");
    v["id"] = json!(id);
    let origin = win().location().origin().unwrap_or_default();
    let target = if origin.is_empty() || origin == "null" { "*".to_string() } else { origin };
    let _ = win().post_message(&ext::to_js(&v), &target);
}

fn on_request(d: &Value) {
    let req = Req {
        id: d["id"].as_str().unwrap_or("").to_string(),
        kind: d["kind"].as_str().unwrap_or("").to_string(),
        options: d["options"].clone(),
        mediation: d["mediation"].as_str().unwrap_or("optional").to_string(),
        target: None,
        items: vec![],
    };
    if req.id.is_empty() || !matches!(req.kind.as_str(), "create" | "get") {
        return;
    }
    let origin = win().location().origin().unwrap_or_default();
    let target = if origin.is_empty() || origin == "null" { "*".to_string() } else { origin };
    let _ = win().post_message(&ext::to_js(&json!({ "nrzpass": "pk-ack", "id": req.id })), &target);
    // Eine neue Anfrage ersetzt eine offene (Seiten rufen get() oft mehrfach auf)
    if let Some(old) = MODAL.with(|m| m.borrow_mut().take()) {
        reply(&old.id, json!({ "error": "Abgebrochen", "name": "NotAllowedError" }));
    }
    if req.kind == "get" && req.mediation == "conditional" {
        if let Some(old) = COND.with(|c| c.borrow_mut().take()) {
            reply(&old.id, json!({ "error": "Abgebrochen", "name": "AbortError" }));
        }
    }
    spawn(async move { load(req).await });
}

async fn load(mut req: Req) {
    let ty = if req.kind == "create" { "passkey_create" } else { "passkey_get" };
    let r = ext::send(json!({ "type": ty, "options": req.options, "mediation": req.mediation })).await;
    if r.is_null() || r["fallback"].as_bool() == Some(true) {
        return reply(&req.id, json!({ "fallback": true }));
    }
    if r["error"].is_string() {
        return reply(&req.id, json!({ "error": r["error"], "name": r["name"] }));
    }
    let rp = r["rpId"].as_str().unwrap_or("").to_string();
    if req.kind == "get" {
        req.items = r["items"].as_array().cloned().unwrap_or_default();
        if req.mediation == "conditional" {
            // Gesperrt oder nichts gespeichert: die eigene Auswahl des Browsers uebernimmt
            if r["locked"].as_bool() == Some(true) || req.items.is_empty() {
                return reply(&req.id, json!({ "fallback": true }));
            }
            COND.with(|c| *c.borrow_mut() = Some(req));
            return;
        }
        if r["locked"].as_bool() != Some(true) && req.items.is_empty() {
            // Kein Passkey in nrzPass: Sicherheitsschluessel/Telefon ueber den Browser
            return reply(&req.id, json!({ "fallback": true }));
        }
    }
    let locked = r["locked"].as_bool() == Some(true);
    if req.kind == "create" {
        req.target = r["suggested"].as_str().map(String::from);
    }
    MODAL.with(|m| *m.borrow_mut() = Some(req.clone()));
    if locked {
        show_locked(&req, &rp);
    } else if r["excluded"].as_bool() == Some(true) {
        show_excluded(&rp);
    } else if req.kind == "create" {
        show_create(&req, &r);
    } else {
        show_get(&req, &rp);
    }
}

fn on_cancel(id: &str) {
    let open = MODAL.with(|m| m.borrow().as_ref().map(|r| r.id == id).unwrap_or(false));
    if open {
        MODAL.with(|m| m.borrow_mut().take());
        close();
        spawn(async {
            ext::send(json!({ "type": "passkey_cancel" })).await;
        });
    }
    COND.with(|c| {
        let mut c = c.borrow_mut();
        if c.as_ref().map(|r| r.id == id).unwrap_or(false) {
            *c = None;
        }
    });
}

// ---------------------------------------------------------------------------------------------
// Bedingte Anmeldung: Zeilen fuers Dropdown
// ---------------------------------------------------------------------------------------------

/// Passkey-Zeilen fuer das Dropdown (nur solange die Seite eine bedingte Anmeldung offen hat).
pub fn dropdown_rows() -> Vec<(Row, String, usize)> {
    COND.with(|c| {
        c.borrow()
            .as_ref()
            .map(|r| {
                r.items
                    .iter()
                    .filter(|i| !i["reprompt"].as_bool().unwrap_or(false))
                    .map(|i| {
                        let row = Row::Passkey {
                            name: i["name"].as_str().unwrap_or("").to_string(),
                            user: i["userName"].as_str().unwrap_or("").to_string(),
                        };
                        (row, i["key"].as_str().unwrap_or("").to_string(), i["index"].as_u64().unwrap_or(0) as usize)
                    })
                    .collect()
            })
            .unwrap_or_default()
    })
}

/// Klick auf einen Passkey im Dropdown.
pub fn use_conditional(key: String, index: usize) {
    let Some(req) = COND.with(|c| c.borrow_mut().take()) else { return };
    spawn(async move {
        // Plan neu anlegen: bedingte Anfragen koennen laenger offen sein als der Plan gilt
        let r = ext::send(json!({ "type": "passkey_get", "options": req.options, "mediation": "conditional" })).await;
        if r["error"].is_string() {
            return reply(&req.id, json!({ "error": r["error"], "name": r["name"] }));
        }
        let r = ext::send(json!({ "type": "passkey_get_confirm", "key": key, "index": index })).await;
        finish_get(&req.id, &r);
    });
}

fn finish_get(id: &str, r: &Value) {
    match &r["credential"] {
        c if c.is_object() => reply(id, json!({ "credential": c })),
        _ => {
            let e = r["error"].as_str().unwrap_or("Anmeldung fehlgeschlagen").to_string();
            bar_text("Anmeldung mit Passkey fehlgeschlagen", &e);
            hide_bar(5000);
            reply(id, json!({ "error": e, "name": "NotAllowedError" }));
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Dialog
// ---------------------------------------------------------------------------------------------

pub(super) const KEY_ICON: &str = r#"<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="10" cy="7" r="4"/><path d="M10.3 15H7a4 4 0 0 0-4 4v2"/><path d="m21.7 16.4-.9-.3"/><path d="m15.2 13.9-.9-.3"/><path d="m16.6 18.7.3-.9"/><path d="m19.1 12.2.3-.9"/><path d="m19.6 18.7-.4-1"/><path d="m16.8 12.3-.4-1"/><path d="m14.3 16.6 1-.4"/><path d="m20.7 13.8 1-.4"/><circle cx="18" cy="15" r="3"/></svg>"#;

fn close() {
    hide_bar(0);
}

fn head(bar: &web_sys::HtmlElement, title: &str, sub: &str) {
    bar.set_inner_html("");
    let row = el("div", "row", None);
    let lg = el("div", "", None);
    lg.set_inner_html(&logo(28));
    row.append_child(&lg).ok();
    let t = el("div", "t", None);
    t.append_child(&el("div", "title", Some(title))).ok();
    if !sub.is_empty() {
        t.append_child(&el("div", "sub", Some(sub))).ok();
    }
    row.append_child(&t).ok();
    let x = el("button", "x", Some("×"));
    let _ = x.set_attribute("data-act", "pk-cancel");
    let _ = x.set_attribute("aria-label", "Abbrechen");
    row.append_child(&x).ok();
    bar.append_child(&row).ok();
}

fn button(text: &str, act: &str, primary: bool) -> web_sys::Element {
    let b = el("button", if primary { "btn primary" } else { "btn" }, Some(text));
    let _ = b.set_attribute("data-act", act);
    b
}

fn option(act: &str, name: &str, sub: &str, selected: bool, icon: bool) -> web_sys::Element {
    let item = el("div", if selected { "item sel" } else { "item" }, None);
    let _ = item.set_attribute("data-act", act);
    let _ = item.set_attribute("role", "option");
    let av = el("div", "av", None);
    if icon {
        av.set_inner_html(KEY_ICON);
    } else {
        av.set_text_content(Some(&name.chars().find(|c| c.is_alphanumeric()).map(|c| c.to_uppercase().to_string()).unwrap_or("+".into())));
    }
    item.append_child(&av).ok();
    let t = el("div", "t", None);
    t.append_child(&el("div", "n", Some(name))).ok();
    if !sub.is_empty() {
        t.append_child(&el("div", "s", Some(sub))).ok();
    }
    item.append_child(&t).ok();
    item
}

fn open(bar: &web_sys::HtmlElement) {
    let _ = bar.class_list().add_1("open");
}

fn show_locked(req: &Req, rp: &str) {
    let Some((_, _, bar)) = ui() else { return };
    let what = if req.kind == "create" { "Passkey speichern" } else { "Mit Passkey anmelden" };
    head(&bar, &format!("{what} – nrzPass ist gesperrt"), &format!("Entsperre nrzPass über das Symbol in der Symbolleiste, dann „Erneut versuchen“. · {rp}"));
    let btns = el("div", "btns", None);
    btns.append_child(&button("Erneut versuchen", "pk-retry", true)).ok();
    btns.append_child(&button("Anderes Gerät", "pk-browser", false)).ok();
    bar.append_child(&btns).ok();
    open(&bar);
}

fn show_excluded(rp: &str) {
    let Some((_, _, bar)) = ui() else { return };
    head(&bar, "Passkey existiert bereits", &format!("Für dieses Konto liegt schon ein Passkey in nrzPass. · {rp}"));
    let btns = el("div", "btns", None);
    btns.append_child(&button("OK", "pk-exists", true)).ok();
    bar.append_child(&btns).ok();
    open(&bar);
}

fn show_create(req: &Req, r: &Value) {
    let Some((_, _, bar)) = ui() else { return };
    let rp_name = r["rpName"].as_str().unwrap_or("");
    let rp = r["rpId"].as_str().unwrap_or("");
    let user = r["userName"].as_str().filter(|u| !u.is_empty()).or(r["userDisplayName"].as_str()).unwrap_or("");
    let title = format!("Passkey für {} in nrzPass speichern?", if rp_name.is_empty() { rp } else { rp_name });
    head(&bar, &title, &if user.is_empty() { rp.to_string() } else { format!("{user} · {rp}") });
    let targets = r["targets"].as_array().cloned().unwrap_or_default();
    if !targets.is_empty() {
        let list = el("div", "list", None);
        list.append_child(&option("pk-target:", "Neuer Eintrag", "Passkey als eigenen Login speichern", req.target.is_none(), false)).ok();
        for t in &targets {
            let key = t["key"].as_str().unwrap_or("");
            let u = t["username"].as_str().unwrap_or("");
            let sel = req.target.as_deref() == Some(key);
            let sub = if u.is_empty() { "Zum Login hinzufügen".to_string() } else { format!("Zum Login hinzufügen · {u}") };
            list.append_child(&option(&format!("pk-target:{key}"), t["name"].as_str().unwrap_or(""), &sub, sel, false)).ok();
        }
        bar.append_child(&list).ok();
    }
    let btns = el("div", "btns", None);
    btns.append_child(&button("Speichern", "pk-save", true)).ok();
    btns.append_child(&button("Anderes Gerät", "pk-browser", false)).ok();
    bar.append_child(&btns).ok();
    open(&bar);
}

fn show_get(req: &Req, rp: &str) {
    let Some((_, _, bar)) = ui() else { return };
    head(&bar, "Mit Passkey anmelden", rp);
    let list = el("div", "list", None);
    let mut shown = 0;
    for (n, i) in req.items.iter().enumerate() {
        let user = i["userName"].as_str().unwrap_or("");
        let name = i["name"].as_str().unwrap_or("");
        let sub = if i["reprompt"].as_bool().unwrap_or(false) {
            "verlangt Master-Passwort – über das nrzPass-Symbol".to_string()
        } else {
            name.to_string()
        };
        list.append_child(&option(&format!("pk-use:{n}"), if user.is_empty() { name } else { user }, &sub, false, true)).ok();
        shown += 1;
    }
    if shown > 0 {
        bar.append_child(&list).ok();
    }
    let btns = el("div", "btns", None);
    btns.append_child(&button("Anderes Gerät", "pk-browser", false)).ok();
    btns.append_child(&button("Abbrechen", "pk-cancel", false)).ok();
    bar.append_child(&btns).ok();
    open(&bar);
}

/// Klick im Dialog (`data-act` beginnt mit `pk-`).
pub fn action(act: &str) {
    let Some(req) = MODAL.with(|m| m.borrow().clone()) else {
        close();
        return;
    };
    let take = || MODAL.with(|m| m.borrow_mut().take());
    match act {
        "pk-cancel" => {
            take();
            close();
            spawn(async { ext::send(json!({ "type": "passkey_cancel" })).await; });
            reply(&req.id, json!({ "error": "Vom Benutzer abgebrochen", "name": "NotAllowedError" }));
        }
        "pk-browser" => {
            take();
            close();
            spawn(async { ext::send(json!({ "type": "passkey_cancel" })).await; });
            reply(&req.id, json!({ "fallback": true }));
        }
        "pk-exists" => {
            take();
            close();
            reply(&req.id, json!({ "error": "Für dieses Konto gibt es schon einen Passkey.", "name": "InvalidStateError" }));
        }
        "pk-retry" => {
            take();
            close();
            spawn(async move { load(req).await });
        }
        "pk-save" => {
            take();
            bar_text("Passkey wird erstellt und verschlüsselt gespeichert …", "");
            spawn(async move {
                let r = ext::send(json!({ "type": "passkey_create_confirm", "target": req.target })).await;
                match &r["credential"] {
                    c if c.is_object() => {
                        bar_text("Passkey in nrzPass gespeichert ✓", "Ende-zu-Ende verschlüsselt");
                        hide_bar(1800);
                        reply(&req.id, json!({ "credential": c }));
                    }
                    _ => {
                        let e = r["error"].as_str().unwrap_or("Speichern fehlgeschlagen").to_string();
                        bar_text("Passkey konnte nicht gespeichert werden", &e);
                        hide_bar(5000);
                        reply(&req.id, json!({ "error": e, "name": "NotAllowedError" }));
                    }
                }
            });
        }
        a if a.starts_with("pk-target:") => {
            let key = a.trim_start_matches("pk-target:");
            let target = (!key.is_empty()).then(|| key.to_string());
            MODAL.with(|m| {
                if let Some(r) = m.borrow_mut().as_mut() {
                    r.target = target;
                }
            });
            if let Some((root, _, _)) = ui() {
                if let Ok(items) = root.query_selector_all(".bar [data-act^='pk-target:']") {
                    for i in 0..items.length() {
                        if let Some(e) = items.item(i).and_then(|n| n.dyn_into::<web_sys::Element>().ok()) {
                            let on = e.get_attribute("data-act").as_deref() == Some(a);
                            let _ = if on { e.class_list().add_1("sel") } else { e.class_list().remove_1("sel") };
                        }
                    }
                }
            }
        }
        a if a.starts_with("pk-use:") => {
            let Some(item) = a.trim_start_matches("pk-use:").parse::<usize>().ok().and_then(|n| req.items.get(n).cloned()) else { return };
            if item["reprompt"].as_bool().unwrap_or(false) {
                return;
            }
            take();
            bar_text("Anmelden mit Passkey …", "");
            spawn(async move {
                let r = ext::send(json!({ "type": "passkey_get_confirm", "key": item["key"], "index": item["index"] })).await;
                if r["credential"].is_object() {
                    close();
                }
                finish_get(&req.id, &r);
            });
        }
        _ => {}
    }
}
