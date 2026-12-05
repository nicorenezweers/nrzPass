//! Tests der JSON-Schicht (wie die Erweiterung sie benutzt).

use super::*;
use nrzpass_core::api::{Cipher, CipherLogin, LoginUri};
use nrzpass_core::vault::{encrypt_cipher, KeyRing};
use nrzpass_core::SymmetricKey;
use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use sha2::{Digest, Sha256};

/// Die Sitzung ist global – Tests nacheinander.
static LOCK: Mutex<()> = Mutex::new(());

fn call(method: &str, input: Value) -> Value {
    let out: Value = serde_json::from_str(&dispatch(method, &input.to_string())).unwrap();
    assert_eq!(out["ok"], true, "{method}: {out}");
    out["data"].clone()
}

fn fail(method: &str, input: Value) -> Value {
    let out: Value = serde_json::from_str(&dispatch(method, &input.to_string())).unwrap();
    assert_eq!(out["ok"], false, "{method} sollte scheitern: {out}");
    out
}

fn b64(b: &[u8]) -> String {
    shared::b64std(b)
}

fn unb64(s: &Value) -> Vec<u8> {
    nrzpass_core::passkey::b64_any(s.as_str().unwrap()).unwrap()
}

fn enc_cipher(keys: &KeyRing, id: &str, plain: Cipher) -> Value {
    let req = encrypt_cipher(keys, &plain).unwrap();
    let mut v = serde_json::to_value(req).unwrap();
    v["id"] = json!(id);
    v["edit"] = json!(true);
    v["object"] = json!("cipher");
    // Server antworten teils in PascalCase
    v
}

/// Sync-Antwort wie vom Server, ein Login mit Passwort + TOTP.
fn sync(keys: &KeyRing) -> Value {
    let login = Cipher {
        cipher_type: 1,
        name: Some("Example".into()),
        login: Some(CipherLogin {
            username: Some("nico@example.com".into()),
            password: Some("geheim-123".into()),
            totp: Some("JBSWY3DPEHPK3PXP".into()),
            uris: Some(vec![LoginUri { uri: Some("https://login.example.com/".into()), ..Default::default() }]),
            ..Default::default()
        }),
        edit: true,
        ..Default::default()
    };
    let note = Cipher { cipher_type: 2, name: Some("Notiz".into()), ..Default::default() };
    json!({
        "profile": {"id": "u1", "email": "nico@example.com", "organizations": []},
        "folders": [],
        "ciphers": [enc_cipher(keys, "c-login", login), enc_cipher(keys, "c-note", note)],
    })
}

fn open_vault() -> (KeyRing, String) {
    let keys = KeyRing::new(SymmetricKey::generate());
    let (vault, wrap) = shared::build_vault("https://pass.example.ch/", "nico@example.com", "dev-1", &keys.user, &sync(&keys), "2026-12-01T00:00:00.000Z").unwrap();
    assert_eq!(vault.server, "https://pass.example.ch");
    let text = serde_json::to_string(&vault).unwrap();
    // Falscher Schluessel -> gesperrt
    let bad = fail("open", json!({"vault": text, "wrapKey": SymmetricKey::generate().to_b64().as_str()}));
    assert_eq!(bad["kind"], "locked");
    let info = call("open", json!({"vault": text, "wrapKey": wrap.to_b64().as_str()}));
    assert_eq!(info["items"], 2);
    (keys, text)
}

#[test]
fn passwords_totp_and_identities() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    open_vault();
    let ids = call("identities", json!({}));
    assert_eq!(ids["passwords"][0]["service"], "https://login.example.com/");
    assert_eq!(ids["passwords"][0]["user"], "nico@example.com");
    assert_eq!(ids["passwords"][0]["record"], "c-login");
    assert_eq!(ids["oneTimeCodes"].as_array().unwrap().len(), 1);
    assert!(ids["passkeys"].as_array().unwrap().is_empty());

    let list = call("list", json!({"services": ["example.com"]}));
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["matches"], true);
    assert_eq!(call("list", json!({"services": ["other.org"]}))[0]["matches"], false);

    let c = call("credential", json!({"record": "c-login"}));
    assert_eq!(c["password"], "geheim-123");
    assert_eq!(c["user"], "nico@example.com");
    // RFC-6238-Schluessel "Hello!..." bei t=59
    let t = call("totp", json!({"record": "c-login", "time": 59}));
    assert_eq!(t["code"].as_str().unwrap().len(), 6);
    assert_eq!(t["remaining"], 1);
    assert_eq!(fail("totp", json!({"record": "c-note"}))["kind"], "notFound");
    assert_eq!(fail("nope", json!({}))["kind"], "invalid");

    call("close", json!({}));
    assert_eq!(fail("identities", json!({}))["kind"], "locked");
}

#[test]
fn passkey_register_and_assert() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    open_vault();
    let handle = b64(b"user-42");
    let create_hash = b64(&Sha256::digest(b"clientDataJSON create"));

    // 1. Passender Login (gleiche Seite, gleicher Benutzer) wird ergaenzt -> PUT
    let r = call("passkeyRegister", json!({
        "rpId": "example.com", "rpName": "Example", "userHandle": handle, "userName": "nico@example.com",
        "clientDataHash": create_hash, "algorithms": [-7]
    }));
    assert_eq!(r["record"], "c-login");
    assert_eq!(r["upload"]["method"], "PUT");
    assert_eq!(r["upload"]["path"], "/api/ciphers/c-login");
    let k = &r["upload"]["body"]["login"]["fido2Credentials"][0];
    assert!(k["keyValue"].as_str().unwrap().starts_with("2."), "privater Schluessel muss verschluesselt sein");
    assert!(r["upload"]["body"]["login"]["password"].as_str().unwrap().starts_with("2."));
    let ao = unb64(&r["attestationObject"]);
    assert_eq!(ao[0], 0xa3);
    let cred_id = r["credentialId"].clone();
    assert_eq!(unb64(&cred_id).len(), 16);
    assert_eq!(r["identity"]["userHandle"], handle);

    // Kennungen enthalten jetzt den Passkey
    let ids = call("identities", json!({}));
    assert_eq!(ids["passkeys"][0]["rpId"], "example.com");
    assert_eq!(ids["passkeys"][0]["credentialId"], cred_id);

    // 2. Anmelden und Signatur mit dem oeffentlichen Schluessel pruefen
    let hash = Sha256::digest(b"clientDataJSON get");
    let a = call("passkeyAssert", json!({"credentialId": cred_id, "rpId": "example.com", "clientDataHash": b64(&hash)}));
    assert_eq!(unb64(&a["userHandle"]), b"user-42");
    assert_eq!(a["record"], "c-login");
    let plain = call("decryptCipher", json!({"record": "c-login"}));
    let pk = unb64(&plain["login"]["fido2Credentials"][0]["keyValue"]);
    let vk = *SigningKey::from_pkcs8_der(&pk).unwrap().verifying_key();
    let mut msg = unb64(&a["authenticatorData"]);
    assert_eq!(&msg[..32], Sha256::digest(b"example.com").as_slice());
    msg.extend_from_slice(&hash);
    vk.verify(&msg, &Signature::from_der(&unb64(&a["signature"])).unwrap()).unwrap();

    // Falsche RP oder unbekannte ID -> nicht gefunden
    assert_eq!(fail("passkeyAssert", json!({"credentialId": cred_id, "rpId": "evil.com", "clientDataHash": b64(&hash)}))["kind"], "notFound");
    // excludeCredentials -> exists
    let ex = fail("passkeyRegister", json!({"rpId": "example.com", "userHandle": handle, "userName": "x", "clientDataHash": create_hash, "exclude": [cred_id]}));
    assert_eq!(ex["kind"], "exists");

    // 3. Fremde Seite -> neuer Login (POST) mit vorlaeufiger ID, danach Server-Antwort uebernehmen
    let r2 = call("passkeyRegister", json!({
        "rpId": "github.com", "userHandle": b64(b"gh"), "userName": "nrz", "clientDataHash": create_hash
    }));
    assert_eq!(r2["upload"]["method"], "POST");
    assert_eq!(r2["upload"]["path"], "/api/ciphers");
    let pending = r2["record"].as_str().unwrap().to_string();
    assert!(pending.starts_with("pending-"));
    assert_eq!(r2["upload"]["body"]["type"], 1);
    let a2 = call("passkeyAssert", json!({"credentialId": r2["credentialId"], "clientDataHash": b64(&hash)}));
    assert_eq!(a2["rpId"], "github.com");

    let mut server = r2["upload"]["body"].clone();
    server["id"] = json!("c-new");
    server["revisionDate"] = json!("2026-12-01T00:00:01.000Z");
    assert_eq!(call("storeCipher", json!({"cipher": server, "replaces": pending})), "c-new");
    let list = call("list", json!({"services": ["https://github.com"]}));
    assert_eq!(list[0]["record"], "c-new");
    assert_eq!(list[0]["passkeys"], 1);
    assert!(list.as_array().unwrap().iter().all(|x| x["record"] != json!(pending)));

    // 4. Unsupported Algorithmus
    let ns = fail("passkeyRegister", json!({"rpId": "a.com", "userHandle": handle, "userName": "x", "clientDataHash": create_hash, "algorithms": [-257]}));
    assert_eq!(ns["kind"], "notSupported");
    call("close", json!({}));
}

#[test]
fn vault_file_is_written_back() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let keys = KeyRing::new(SymmetricKey::generate());
    let (vault, wrap) = shared::build_vault("https://s", "e@x", "d", &keys.user, &sync(&keys), "t").unwrap();
    let dir = std::env::temp_dir().join(format!("nrzpass-ffi-test-{}", std::process::id()));
    let path = dir.join("nrzPass/vault.json");
    session::write_atomic(&path, &serde_json::to_vec(&vault).unwrap()).unwrap();
    call("open", json!({"vaultPath": path.to_str().unwrap(), "wrapKey": wrap.to_b64().as_str()}));
    call("passkeyRegister", json!({"rpId": "example.com", "userHandle": b64(b"u"), "userName": "nico@example.com", "clientDataHash": b64(&[1u8; 32])}));
    call("close", json!({}));
    let again: shared::SharedVault = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(again.ciphers.iter().any(|c| c.login.as_ref().and_then(|l| l.fido2_credentials.as_ref()).is_some_and(|k| !k.is_empty())));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn c_abi_roundtrip() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let m = CString::new("version").unwrap();
    unsafe {
        let out = nrz_call(m.as_ptr(), std::ptr::null());
        let v: Value = serde_json::from_str(CStr::from_ptr(out).to_str().unwrap()).unwrap();
        nrz_free(out);
        assert_eq!(v["data"]["appGroup"], shared::APP_GROUP);
        let bad = CString::new("{kein json").unwrap();
        let out = nrz_open(bad.as_ptr());
        let v: Value = serde_json::from_str(CStr::from_ptr(out).to_str().unwrap()).unwrap();
        nrz_free(out);
        assert_eq!(v["ok"], false);
    }
}

#[test]
fn tokens_rotated() {
    let t = call("tokensRotated", json!({"tokens": {"server": "s", "access": "a", "refresh": "r1"}, "accessToken": "a2", "refreshToken": "r2", "expiresIn": 7200}));
    assert_eq!(t["refresh"], "r2");
    assert_eq!(t["supersedes"][0], shared::token_hash("r1"));
}

#[test]
fn login_and_build_vault() {
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // Prelogin: Server-Antwort pruefen, zu schwache Vorgaben ablehnen
    let k = call("prelogin", json!({"Kdf": 0, "KdfIterations": 100000}));
    assert_eq!(k["kdf"], 0);
    assert_eq!(k["kdfIterations"], 100000);
    assert_eq!(fail("prelogin", json!({"kdf": 0, "kdfIterations": 1000}))["kind"], "security");

    // Konto wie auf dem Server
    let acc = nrzpass_core::crypto::make_account("geheimes-passwort", "Nico@Example.com ", nrzpass_core::Kdf::Pbkdf2 { iterations: 100_000 }, false).unwrap();
    let kdf = json!({"kdf": 0, "kdfIterations": 100000});
    let mut req = json!({"password": "geheimes-passwort", "email": "Nico@Example.com "});
    req.as_object_mut().unwrap().extend(kdf.as_object().unwrap().clone());
    let h = call("loginHash", req.clone());
    assert_eq!(h["hash"], acc.master_password_hash);

    let keys = KeyRing::new(acc.user_key.clone());
    let mut sync = sync(&keys);
    sync["profile"]["key"] = json!(acc.protected_user_key);
    let mut b = json!({"server": "https://pass.example.ch/", "email": "nico@example.com", "deviceId": "dev", "password": "geheimes-passwort", "sync": sync});
    b.as_object_mut().unwrap().extend(kdf.as_object().unwrap().clone());
    let out = call("buildVault", b.clone());
    assert_eq!(out["items"], 2);
    assert_eq!(out["vault"]["server"], "https://pass.example.ch");
    assert_eq!(out["identities"]["passwords"][0]["record"], "c-login");
    let wrap = out["wrapKey"].as_str().unwrap().to_string();
    call("open", json!({"vault": out["vault"].to_string(), "wrapKey": wrap}));

    // Neuer Abgleich bei offener Sitzung, Wrap-Key bleibt
    let up = call("updateVault", json!({"sync": sync, "wrapKey": wrap}));
    assert_eq!(up["wrapKey"], json!(wrap));
    assert_eq!(up["items"], 2);
    assert_eq!(call("status", json!({}))["open"], true);
    call("close", json!({}));
    assert_eq!(fail("updateVault", json!({"sync": sync, "wrapKey": wrap}))["kind"], "locked");

    // Mit "path" schreibt Rust die Datei selbst
    let dir = std::env::temp_dir().join(format!("nrzpass-ffi-login-{}", std::process::id()));
    let path = dir.join("nrzPass/vault.json");
    b["path"] = json!(path.to_str().unwrap());
    let out = call("buildVault", b.clone());
    assert!(out.get("vault").is_none());
    call("open", json!({"vaultPath": path.to_str().unwrap(), "wrapKey": out["wrapKey"]}));
    call("close", json!({}));
    let _ = std::fs::remove_dir_all(&dir);

    // Falsches Passwort
    b["password"] = json!("falsch");
    assert_eq!(fail("buildVault", b)["kind"], "invalid");
}
