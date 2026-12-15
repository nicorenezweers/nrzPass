//! Automatische Uebernahme der alten Turso-Datenbank in eine KDBX-Datei beim ersten Login.

use nrzpass_core::crypto::{self, Kdf, MasterKey};
use nrzpass_core::vault::KeyRing;
use serde_json::{json, Value};
use std::net::SocketAddr;

const KDF: Kdf = Kdf::Argon2id { iterations: 2, memory: 16, parallelism: 1 };
const EMAIL: &str = "alt@example.ch";

#[tokio::test]
async fn legacy_db_is_migrated_on_login() {
    let dir = std::env::temp_dir().join(format!("nrzpass-mig-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut cfg = nrzpass_server::Config::for_dir(dir.clone());
    cfg.identity_rate_per_min = 10_000;
    std::fs::create_dir_all(&cfg.download_dir).unwrap();
    let keys = nrzpass_server::keys::ServerKeys::load(&cfg).unwrap();
    let pw = "Altes-Master-Passwort-1";
    let acc = crypto::make_account(pw, EMAIL, KDF, true).unwrap();
    let mk = MasterKey::derive(pw, EMAIL, KDF).unwrap();
    let hash = mk.password_hash(pw);
    let pw_hash = nrzpass_server::auth::hash_password(&hash).unwrap();
    let uid = uuid::Uuid::new_v4().to_string();
    let user_key = acc.user_key.clone();
    let keys_ring = KeyRing::new(user_key.clone());
    let enc_name = keys_ring.user.encrypt_str("Alter Eintrag").to_string();
    let enc_pw = keys_ring.user.encrypt_str("alt-geheim").to_string();
    let data_json = json!({
        "name": enc_name,
        "login": {"username": null, "password": enc_pw, "totp": null, "uris": [{"uri": keys_ring.user.encrypt_str("https://alt.example").to_string(), "match": null}]},
        "notes": null, "fields": null, "passwordHistory": null
    }).to_string();

    let fid = uuid::Uuid::new_v4().to_string();
    let cid = uuid::Uuid::new_v4().to_string();
    // Alte Turso-Datenbank im bisherigen Schema anlegen
    {
        let p = dir.join("nrzpass.db");
        let db = turso::Builder::new_local(p.to_str().unwrap())
            .experimental_encryption(true)
            .with_encryption(turso::EncryptionOpts { cipher: "aegis256".into(), hexkey: keys.db_key_hex().to_string() })
            .build().await.unwrap();
        let c = db.connect().unwrap();
        c.execute_batch(format!(
            "CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT, pw_hash TEXT NOT NULL, hint TEXT, akey TEXT NOT NULL, private_key TEXT, public_key TEXT, kdf INTEGER NOT NULL, kdf_iter INTEGER NOT NULL, kdf_mem INTEGER, kdf_par INTEGER, security_stamp TEXT NOT NULL, totp_secret TEXT, totp_last_step INTEGER NOT NULL DEFAULT 0, created_ms INTEGER NOT NULL, revision_ms INTEGER NOT NULL, failed_logins INTEGER NOT NULL DEFAULT 0, locked_until INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE devices (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, identifier TEXT NOT NULL, name TEXT NOT NULL, dtype INTEGER NOT NULL, refresh_hash TEXT, refresh_expires INTEGER NOT NULL DEFAULT 0, remember_hash TEXT, remember_expires INTEGER NOT NULL DEFAULT 0, created_ms INTEGER NOT NULL, last_seen_ms INTEGER NOT NULL);
             CREATE TABLE old_refresh (hash TEXT PRIMARY KEY, device_id TEXT NOT NULL, expires INTEGER NOT NULL);
             CREATE TABLE access_tokens (hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, device_id TEXT NOT NULL, expires INTEGER NOT NULL);
             CREATE TABLE folders (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, name TEXT NOT NULL, revision_ms INTEGER NOT NULL);
             CREATE TABLE ciphers (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, folder_id TEXT, ctype INTEGER NOT NULL, favorite INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL, created_ms INTEGER NOT NULL, revision_ms INTEGER NOT NULL, deleted_ms INTEGER);
             CREATE TABLE linked_accounts (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, data TEXT NOT NULL, revision_ms INTEGER NOT NULL);
             CREATE TABLE events (id INTEGER PRIMARY KEY, user_id TEXT NOT NULL, kind TEXT NOT NULL, ip TEXT, device TEXT, at_ms INTEGER NOT NULL);"
        ).as_str()).await.unwrap();
        let now = 1_700_000_000_000i64;
        c.execute(
            "INSERT INTO users (id,email,name,pw_hash,hint,akey,private_key,public_key,kdf,kdf_iter,kdf_mem,kdf_par,security_stamp,created_ms,revision_ms) VALUES (?1,?2,?3,?4,NULL,?5,?6,?7,?8,?9,?10,?11,?12,?13,?13)",
            turso::params![uid.as_str(), EMAIL, "Alt", pw_hash.as_str(), acc.protected_user_key.as_str(), acc.encrypted_private_key.as_str(), acc.public_key_b64.as_str(), KDF.kind(), KDF.iterations(), KDF.memory().unwrap(), KDF.parallelism().unwrap(), "stamp", now],
        ).await.unwrap();
        c.execute("INSERT INTO folders (id,user_id,name,revision_ms) VALUES (?1,?2,?3,?4)",
            turso::params![fid.as_str(), uid.as_str(), keys_ring.user.encrypt_str("Altordner").to_string(), now]).await.unwrap();
        c.execute("INSERT INTO ciphers (id,user_id,folder_id,ctype,favorite,data,created_ms,revision_ms,deleted_ms) VALUES (?1,?2,?3,1,0,?4,?5,?5,NULL)",
            turso::params![cid.as_str(), uid.as_str(), fid.as_str(), data_json.as_str(), now]).await.unwrap();
    }

    // Server starten: uebernimmt die Alt-Datenbank
    let app = nrzpass_server::build(cfg).await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>()).await.unwrap();
    });
    let base = format!("http://{addr}");
    let http = reqwest::Client::new();
    let vault_path = dir.join("vaults").join(format!("{uid}.kdbx"));
    assert!(vault_path.exists(), "Migration legt KDBX-Datei an");

    // Vor dem Login: Uebergangsschluessel, noch nicht aus dem Master-Passwort abgeleitet
    let pre: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("accounts").join(format!("{uid}.json"))).unwrap()).unwrap();
    assert_eq!(pre["legacy_pending"], true);

    // Login mit Master-Passwort uebernimmt und schluesselt um
    let resp = http.post(format!("{base}/identity/connect/token"))
        .form(&[("grant_type", "password"), ("username", EMAIL), ("password", hash.as_str()), ("scope", "api offline_access"), ("client_id", "web"), ("deviceType", "10"), ("deviceIdentifier", "mig-test"), ("deviceName", "Test")])
        .send().await.unwrap();
    assert_eq!(resp.status(), 200);
    let tok: Value = resp.json().await.unwrap();
    assert!(tok["UserDecryptionOptions"]["masterPasswordUnlock"]["masterKeyWrappedUserKey"].is_string());
    let access = tok["access_token"].as_str().unwrap().to_string();

    let sync: Value = http.get(format!("{base}/api/sync")).bearer_auth(&access).send().await.unwrap().json().await.unwrap();
    assert_eq!(sync["ciphers"].as_array().unwrap().len(), 1);
    assert_eq!(sync["folders"].as_array().unwrap().len(), 1);
    assert_eq!(sync["ciphers"][0]["id"], cid);

    // Nach dem Login: Tresor mit dem aus dem Master-Passwort abgeleiteten Schluessel verschluesselt
    let post: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("accounts").join(format!("{uid}.json"))).unwrap()).unwrap();
    assert_eq!(post["legacy_pending"], false);
    let key = nrzpass_server::vaultfile::derive_key_b64(&hash, post["kdbx_salt"].as_str().unwrap());
    let v = nrzpass_server::vaultfile::load(&vault_path, &key).unwrap();
    assert_eq!(v.ciphers.len(), 1);
    assert_eq!(v.folders.len(), 1);
    assert_eq!(v.ciphers[0].folder_id.as_deref(), Some(fid.as_str()));
    let _ = std::fs::remove_dir_all(&dir);
}
