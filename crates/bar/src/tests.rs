//! Tests: Dispatch gegen einen Test-Tresor mit Fake-Touch-ID, Socket-Roundtrip.

use crate::core::{Confirm, Conn, Core};
use crate::proto;
use crate::socket;
use crate::store::{Config, MemStore};
use nrzpass_apple_ffi::shared;
use nrzpass_core::api::{Cipher, CipherLogin, LoginUri};
use nrzpass_core::vault::{encrypt_cipher, KeyRing};
use nrzpass_core::SymmetricKey;
use serde_json::{json, Value};
use std::io::BufReader;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const EXT: &str = "abcdefghijklmnopabcdefghijklmnop";

/// Fake-Touch-ID: antwortet wie eingestellt und merkt sich die Begruendungen.
#[derive(Clone, Default)]
struct Fake {
    allow: Arc<AtomicBool>,
    calls: Arc<AtomicUsize>,
    reasons: Arc<Mutex<Vec<String>>>,
}

impl Confirm for Fake {
    fn confirm(&self, reason: &str) -> bool {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.reasons.lock().unwrap().push(reason.to_string());
        self.allow.load(Ordering::SeqCst)
    }
}

fn enc(keys: &KeyRing, id: &str, plain: Cipher) -> Value {
    let mut v = serde_json::to_value(encrypt_cipher(keys, &plain).unwrap()).unwrap();
    v["id"] = json!(id);
    v["edit"] = json!(true);
    v["object"] = json!("cipher");
    v
}

fn login_cipher(name: &str, uri: &str, totp: Option<&str>) -> Cipher {
    Cipher {
        cipher_type: 1,
        name: Some(name.into()),
        login: Some(CipherLogin {
            username: Some("nico@example.com".into()),
            password: Some(format!("pw-{name}")),
            totp: totp.map(Into::into),
            uris: Some(vec![LoginUri { uri: Some(uri.into()), ..Default::default() }]),
            ..Default::default()
        }),
        edit: true,
        ..Default::default()
    }
}

struct Fixture {
    core: Arc<Core>,
    fake: Fake,
    _dir: tempfile::TempDir,
}

fn fixture() -> Fixture {
    let keys = KeyRing::new(SymmetricKey::generate());
    let sync = json!({
        "profile": {"id": "u1", "email": "nico@example.com", "organizations": []},
        "folders": [],
        "ciphers": [
            enc(&keys, "c-ex", login_cipher("Example", "https://login.example.com/", Some("JBSWY3DPEHPK3PXP"))),
            enc(&keys, "c-other", login_cipher("Andere", "https://other.test/", None)),
        ],
    });
    let (vault, wrap) = shared::build_vault("https://pass.example.ch", "nico@example.com", "dev", &keys.user, &sync, &shared::now_iso()).unwrap();
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("vault.json"), serde_json::to_vec(&vault).unwrap()).unwrap();
    Config { extension_ids: vec![EXT.into()], ..Default::default() }.save(dir.path()).unwrap();
    let keystore = MemStore::default();
    crate::store::KeyStore::set(&keystore, shared::WRAP_KEY_ACCOUNT, &wrap.to_b64()).unwrap();
    let fake = Fake::default();
    fake.allow.store(true, Ordering::SeqCst);
    let core = Core::new(dir.path().to_path_buf(), Box::new(fake.clone()), Box::new(keystore));
    Fixture { core, fake, _dir: dir }
}

fn call(f: &Fixture, conn: &mut Conn, method: &str, params: Value) -> Value {
    f.core.handle(conn, &json!({ "id": 7, "method": method, "params": params }))
}

fn authorized(f: &Fixture) -> Conn {
    let mut c = Conn::default();
    let r = call(f, &mut c, "hello", json!({ "origin": format!("chrome-extension://{EXT}/") }));
    assert_eq!(r["ok"], true, "{r}");
    c
}

#[test]
fn hello_and_authorization() {
    let f = fixture();
    let mut c = Conn::default();
    let r = call(&f, &mut c, "hello", json!({}));
    assert_eq!(r["data"], json!({"app": "nrzpass-bar", "version": env!("CARGO_PKG_VERSION"), "protocol": 1}));
    assert_eq!(r["id"], 7);
    // ohne Ausweis keine Methoden
    assert_eq!(call(&f, &mut c, "status", json!({}))["kind"], "denied");
    // fremde Erweiterung
    let other = "ponmlkjihgfedcbaponmlkjihgfedcba";
    let r = call(&f, &mut c, "hello", json!({ "origin": format!("chrome-extension://{other}/") }));
    assert_eq!(r["kind"], "denied");
    assert_eq!(call(&f, &mut c, "list", json!({"url": "https://example.com"}))["kind"], "denied");
    assert_eq!(f.fake.calls.load(Ordering::SeqCst), 0);
    let mut c = authorized(&f);
    let r = call(&f, &mut c, "status", json!({}));
    assert_eq!(r["data"], json!({"loggedIn": true, "locked": true, "email": "nico@example.com", "server": "https://pass.example.ch"}));
    assert_eq!(call(&f, &mut c, "gibtsnicht", json!({}))["kind"], "invalid");
}

#[test]
fn unlock_list_credential_totp() {
    let f = fixture();
    let mut c = authorized(&f);
    // Listen entsperren per Touch ID (einmal), danach nicht mehr
    let r = call(&f, &mut c, "list", json!({"url": "https://login.example.com/signin"}));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(f.fake.calls.load(Ordering::SeqCst), 1);
    let items = r["data"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0]["record"], "c-ex");
    assert_eq!(items[0]["matches"], true);
    assert_eq!(items[1]["matches"], false);
    assert!(items[0].get("password").is_none());
    let r = call(&f, &mut c, "list", json!({"url": "https://login.example.com/"}));
    assert_eq!(r["ok"], true);
    assert_eq!(f.fake.calls.load(Ordering::SeqCst), 1);

    // Geheimnis: Touch ID pro Vorgang, Begruendung mit Host
    let r = call(&f, &mut c, "credential", json!({"record": "c-ex", "url": "https://login.example.com/signin"}));
    assert_eq!(r["data"], json!({"record": "c-ex", "user": "nico@example.com", "password": "pw-Example"}));
    assert_eq!(f.fake.calls.load(Ordering::SeqCst), 2);
    assert_eq!(f.fake.reasons.lock().unwrap().last().unwrap(), "Passwort für login.example.com ausfüllen");
    let r = call(&f, &mut c, "totp", json!({"record": "c-ex", "url": "https://login.example.com/"}));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["data"]["code"].as_str().unwrap().len(), 6);
    assert_eq!(f.fake.calls.load(Ordering::SeqCst), 3);
    // Kein TOTP vorhanden
    let r = call(&f, &mut c, "totp", json!({"record": "c-other", "url": "https://other.test/"}));
    assert_eq!(r["kind"], "notFound");

    // Sperren
    assert_eq!(call(&f, &mut c, "lock", json!({}))["ok"], true);
    assert_eq!(call(&f, &mut c, "status", json!({}))["data"]["locked"], true);
}

#[test]
fn locked_secret_uses_one_prompt() {
    let f = fixture();
    let mut c = authorized(&f);
    let r = call(&f, &mut c, "credential", json!({"record": "c-ex", "url": "https://login.example.com/"}));
    assert_eq!(r["ok"], true, "{r}");
    // Entsperren und Ausfuellen sind ein Vorgang: eine Bestaetigung
    assert_eq!(f.fake.calls.load(Ordering::SeqCst), 1);
    assert!(f.core.is_unlocked());
}

#[test]
fn denied_and_mismatch() {
    let f = fixture();
    let mut c = authorized(&f);
    f.fake.allow.store(false, Ordering::SeqCst);
    // abgelehnt: bleibt gesperrt, kein Geheimnis
    let r = call(&f, &mut c, "credential", json!({"record": "c-ex", "url": "https://login.example.com/"}));
    assert_eq!((r["ok"].clone(), r["kind"].clone()), (json!(false), json!("denied")));
    assert!(!r.to_string().contains("pw-Example"));
    assert_eq!(call(&f, &mut c, "unlock", json!({}))["kind"], "denied");
    assert_eq!(call(&f, &mut c, "status", json!({}))["data"]["locked"], true);

    // entsperrt, aber Geheimnis-Vorgang abgelehnt
    f.fake.allow.store(true, Ordering::SeqCst);
    assert_eq!(call(&f, &mut c, "unlock", json!({}))["data"]["locked"], false);
    f.fake.allow.store(false, Ordering::SeqCst);
    let r = call(&f, &mut c, "totp", json!({"record": "c-ex", "url": "https://login.example.com/"}));
    assert_eq!(r["kind"], "denied");

    // URL passt nicht: Absage VOR der Touch-ID-Abfrage, auch wenn der Nutzer zustimmen wuerde
    f.fake.allow.store(true, Ordering::SeqCst);
    let before = f.fake.calls.load(Ordering::SeqCst);
    for url in ["https://evil.test/", "https://example.com.evil.test/", "https://other.test/"] {
        let r = call(&f, &mut c, "credential", json!({"record": "c-ex", "url": url}));
        assert_eq!(r["kind"], "notFound", "{url}: {r}");
        assert!(!r.to_string().contains("pw-"));
    }
    assert_eq!(f.fake.calls.load(Ordering::SeqCst), before);
    assert_eq!(call(&f, &mut c, "credential", json!({"record": "nope", "url": "https://login.example.com/"}))["kind"], "notFound");
    assert_eq!(call(&f, &mut c, "credential", json!({"record": "c-ex"}))["kind"], "invalid");
}

#[test]
fn passkeys_and_rp_check() {
    let f = fixture();
    let mut c = authorized(&f);
    let r = call(&f, &mut c, "passkeys", json!({"rpId": "example.com", "allow": []}));
    assert_eq!(r["data"], json!([]), "{r}");
    // rpId muss zur Seite passen
    let req = json!({"url": "https://evil.test/", "rpId": "example.com", "credentialId": "AAAA", "clientDataHash": "AAAA"});
    assert_eq!(call(&f, &mut c, "passkeyAssert", req)["kind"], "invalid");
    let req = json!({"url": "https://evil.test/", "rpId": "example.com", "userHandle": "AAAA", "userName": "x", "clientDataHash": "AAAA"});
    assert_eq!(call(&f, &mut c, "passkeyRegister", req)["kind"], "invalid");
    // passende Seite, aber unbekannter Passkey
    let req = json!({"url": "https://login.example.com/", "rpId": "example.com", "credentialId": "AAAA", "clientDataHash": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"});
    assert_eq!(call(&f, &mut c, "passkeyAssert", req)["kind"], "notFound");
}

#[test]
fn not_logged_in() {
    let dir = tempfile::tempdir().unwrap();
    let fake = Fake::default();
    fake.allow.store(true, Ordering::SeqCst);
    let core = Core::new(dir.path().to_path_buf(), Box::new(fake.clone()), Box::new(MemStore::default()));
    let mut c = Conn { origin_ok: true };
    let r = core.handle(&mut c, &json!({"id": 1, "method": "status"}));
    assert_eq!(r["data"]["loggedIn"], false);
    let r = core.handle(&mut c, &json!({"id": 2, "method": "unlock"}));
    assert_eq!(r["kind"], "locked");
    assert_eq!(fake.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn auto_lock() {
    let f = fixture();
    let mut c = authorized(&f);
    call(&f, &mut c, "unlock", json!({}));
    f.core.tick();
    assert!(f.core.is_unlocked());
    f.core.config.lock().unwrap().auto_lock_minutes = 0;
    f.core.tick();
    assert!(f.core.is_unlocked(), "0 = nie sperren");
    f.core.config.lock().unwrap().auto_lock_minutes = 5;
    f.core.st.lock().unwrap().last = std::time::Instant::now() - std::time::Duration::from_secs(301);
    f.core.tick();
    assert!(!f.core.is_unlocked());
}

#[test]
fn socket_roundtrip() {
    let f = fixture();
    let sock = f._dir.path().join("bar.sock");
    let listener = socket::bind(&sock).unwrap();
    // Zweite Instanz erkennt die laufende
    assert!(socket::bind(&sock).is_err());
    socket::spawn_server(f.core.clone(), listener);
    let mut s = UnixStream::connect(&sock).unwrap();
    let mut rd = BufReader::new(s.try_clone().unwrap());
    let mut ask = |v: Value| {
        proto::write_line(&mut s, &v).unwrap();
        serde_json::from_str::<Value>(&proto::read_line(&mut rd).unwrap().unwrap()).unwrap()
    };
    assert_eq!(ask(json!({"id": 1, "method": "hello", "params": {}}))["data"]["protocol"], 1);
    assert_eq!(ask(json!({"id": 2, "method": "status"}))["kind"], "denied");
    let r = ask(json!({"id": 3, "method": "hello", "params": {"origin": format!("chrome-extension://{EXT}/")}}));
    assert_eq!(r["ok"], true);
    let r = ask(json!({"id": 4, "method": "status"}));
    assert_eq!((r["id"].clone(), r["data"]["locked"].clone()), (json!(4), json!(true)));
    proto::write_line(&mut s, &json!("kein Objekt")).unwrap();
    let bad: Value = serde_json::from_str(&proto::read_line(&mut rd).unwrap().unwrap()).unwrap();
    assert_eq!(bad["kind"], "invalid");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777, 0o600);
}
