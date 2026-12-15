//! Einmalige Uebernahme der bisherigen Turso-Datenbank (`DATA_DIR/nrzpass.db`) in die
//! neue dateibasierte Speicherung mit KeePass-Tresoren.
//!
//! Die alte Datei wird nur lesend geoeffnet und bleibt als Backup liegen. Fuer jeden Benutzer
//! wird eine KDBX-Datei mit seinen Ordnern/Eintraegen angelegt (zunaechst mit einem zufaelligen
//! Uebergangsschluessel, damit laufende Sitzungen sofort weiter funktionieren). Beim ersten
//! Login mit dem Master-Passwort wird der Tresor auf den aus dem Master-Passwort abgeleiteten
//! Schluessel umgeschluesselt.

use crate::keys::ServerKeys;
use crate::store::{AccessToken, Device, Event, Linked, OldRefresh, Store, UserData};
use crate::vaultfile::{self, CipherRow, FolderRow, VaultData};
use std::path::Path;
use turso::{Builder, Connection, EncryptionOpts, Value};

async fn rows(c: &Connection, sql: &str) -> Result<Vec<Vec<Value>>, String> {
    let mut q = c.query(sql, Vec::<Value>::new()).await.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    while let Some(r) = q.next().await.map_err(|e| e.to_string())? {
        let mut v = Vec::new();
        for i in 0..r.column_count() {
            v.push(r.get_value(i).map_err(|e| e.to_string())?);
        }
        out.push(v);
    }
    Ok(out)
}

fn text(v: &Value) -> String {
    match v {
        Value::Text(s) => s.clone(),
        Value::Integer(i) => i.to_string(),
        _ => String::new(),
    }
}

fn opt_text(v: &Value) -> Option<String> {
    match v {
        Value::Text(s) => Some(s.clone()),
        _ => None,
    }
}

fn int(v: &Value) -> i64 {
    match v {
        Value::Integer(i) => *i,
        Value::Real(f) => *f as i64,
        Value::Text(s) => s.parse().unwrap_or(0),
        _ => 0,
    }
}

fn opt_int(v: &Value) -> Option<i64> {
    match v {
        Value::Null => None,
        x => Some(int(x)),
    }
}

pub async fn migrate(data_dir: &Path, store: &Store, keys: &ServerKeys) -> Result<usize, String> {
    let legacy_path = data_dir.join("nrzpass.db");
    if !legacy_path.exists() {
        return Ok(0);
    }
    let p = legacy_path.to_str().ok_or("Pfad der alten Datenbank ist kein UTF-8")?;
    let db = Builder::new_local(p)
        .experimental_encryption(true)
        .with_encryption(EncryptionOpts { cipher: "aegis256".into(), hexkey: keys.db_key_hex().to_string() })
        .build()
        .await
        .map_err(|e| format!("Alte Datenbank {p} laesst sich nicht oeffnen: {e}"))?;
    let c = db.connect().map_err(|e| e.to_string())?;

    let user_rows = match rows(&c, "SELECT id, email, name, pw_hash, hint, akey, private_key, public_key, kdf, kdf_iter, kdf_mem, kdf_par, security_stamp, totp_secret, totp_last_step, created_ms, revision_ms, failed_logins, locked_until FROM users").await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("WARNUNG: Alte Datenbank konnte nicht gelesen werden ({e}) – Uebernahme uebersprungen.");
            return Ok(0);
        }
    };

    let mut migrated = 0usize;
    for r in &user_rows {
        let id = text(&r[0]);
        if store.get(&id).await.is_some() {
            continue; // bereits uebernommen
        }
        let email = text(&r[1]);
        let mut u = UserData {
            id: id.clone(),
            email: email.clone(),
            name: opt_text(&r[2]),
            pw_hash: text(&r[3]),
            hint: opt_text(&r[4]),
            akey: text(&r[5]),
            private_key: opt_text(&r[6]),
            public_key: opt_text(&r[7]),
            kdf: int(&r[8]),
            kdf_iter: int(&r[9]),
            kdf_mem: opt_int(&r[10]),
            kdf_par: opt_int(&r[11]),
            security_stamp: text(&r[12]),
            totp_secret: opt_text(&r[13]),
            totp_last_step: int(&r[14]),
            created_ms: int(&r[15]),
            revision_ms: int(&r[16]),
            failed_logins: int(&r[17]),
            locked_until: int(&r[18]),
            kdbx_salt: vaultfile::random_salt(),
            legacy_pending: true,
            ..Default::default()
        };

        let idq = id.replace('\'', "''");
        for d in rows(&c, &format!("SELECT id, identifier, name, dtype, refresh_hash, refresh_expires, remember_hash, remember_expires, created_ms, last_seen_ms FROM devices WHERE user_id = '{idq}'")).await.unwrap_or_default() {
            u.devices.push(Device {
                id: text(&d[0]),
                identifier: text(&d[1]),
                name: text(&d[2]),
                dtype: int(&d[3]),
                refresh_hash: opt_text(&d[4]),
                refresh_expires: int(&d[5]),
                remember_hash: opt_text(&d[6]),
                remember_expires: int(&d[7]),
                created_ms: int(&d[8]),
                last_seen_ms: int(&d[9]),
            });
        }
        for d in rows(&c, &format!("SELECT hash, device_id, expires FROM old_refresh WHERE device_id IN (SELECT id FROM devices WHERE user_id = '{idq}')")).await.unwrap_or_default() {
            u.old_refresh.push(OldRefresh { hash: text(&d[0]), device_id: text(&d[1]), expires: int(&d[2]) });
        }
        for d in rows(&c, &format!("SELECT hash, user_id, device_id, expires FROM access_tokens WHERE user_id = '{idq}'")).await.unwrap_or_default() {
            u.access_tokens.push(AccessToken { hash: text(&d[0]), user_id: text(&d[1]), device_id: text(&d[2]), expires: int(&d[3]) });
        }
        for d in rows(&c, &format!("SELECT id, data, revision_ms FROM linked_accounts WHERE user_id = '{idq}'")).await.unwrap_or_default() {
            u.linked.push(Linked { id: text(&d[0]), data: text(&d[1]), revision_ms: int(&d[2]) });
        }
        for d in rows(&c, &format!("SELECT kind, ip, device, at_ms FROM events WHERE user_id = '{idq}' ORDER BY id DESC LIMIT 1000")).await.unwrap_or_default() {
            u.events.push(Event { kind: text(&d[0]), ip: opt_text(&d[1]), device: opt_text(&d[2]), at_ms: int(&d[3]) });
        }

        let mut vault = VaultData::default();
        for f in rows(&c, &format!("SELECT id, name, revision_ms FROM folders WHERE user_id = '{idq}'")).await.unwrap_or_default() {
            vault.folders.push(FolderRow { id: text(&f[0]), name: text(&f[1]), revision_ms: int(&f[2]) });
        }
        for x in rows(&c, &format!("SELECT id, folder_id, ctype, favorite, data, created_ms, revision_ms, deleted_ms FROM ciphers WHERE user_id = '{idq}'")).await.unwrap_or_default() {
            vault.ciphers.push(CipherRow {
                id: text(&x[0]),
                folder_id: opt_text(&x[1]),
                ctype: int(&x[2]),
                favorite: int(&x[3]),
                data: text(&x[4]),
                created_ms: int(&x[5]),
                revision_ms: int(&x[6]),
                deleted_ms: opt_int(&x[7]),
            });
        }

        // Uebergangsschluessel zufaellig; beim ersten Login wird auf den Master-Schluessel umgeschluesselt.
        let mut key = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut key);
        let path = store.vault_path(&id);
        vaultfile::create_empty(&path, &key, &email)?;
        if !vault.folders.is_empty() || !vault.ciphers.is_empty() {
            vaultfile::save(&path, &key, &vault)?;
        }
        u.kdbx_key = Some(vaultfile::seal_key(keys, &key, &id));
        store.put(&u).await?;
        migrated += 1;
    }
    if migrated > 0 {
        eprintln!("nrzPass: {migrated} Benutzer aus der alten Datenbank in KDBX-Tresore uebernommen (Alt-Datei bleibt als Backup).");
    }
    Ok(migrated)
}
