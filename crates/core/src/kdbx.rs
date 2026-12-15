//! Import bestehender KeePass-Datenbanken (KDBX 3/4) – laeuft komplett im Client (Zero-Knowledge).
//!
//! Die KDBX-Datei wird lokal mit dem KeePass-Passwort (und optional einer Keyfile) entschluesselt,
//! in nrzPass-Eintraege umgewandelt und anschliessend wie jeder andere Import verschluesselt
//! hochgeladen. Der Server sieht die KDBX-Datei und das Passwort dafuer nie.

use crate::api::{self, Cipher, CipherLogin, LoginUri};
use crate::vault::Imported;
use keepass::db::{EntryRef, GroupRef};
use keepass::{Database, DatabaseKey};
use std::io::Cursor;

fn collect(g: GroupRef<'_>, path: &[String], is_root: bool, out: &mut Imported) {
    let mut here = path.to_vec();
    // Wurzelgruppe nicht als Ordner zaehlen, Untergruppen schon
    if !is_root && !g.name.is_empty() {
        here.push(g.name.clone());
    }
    for e in g.entries() {
        if let Some(c) = entry_to_cipher(&e) {
            let folder = if here.is_empty() { None } else { Some(here.join(" / ")) };
            out.items.push(c);
            out.folder_of.push(folder);
        }
    }
    for sub in g.groups() {
        collect(sub, &here, false, out);
    }
}

fn entry_to_cipher(e: &EntryRef<'_>) -> Option<Cipher> {
    // nrzPass-eigene Tresore (KDBX mit nrzpass.cipher) nicht erneut importieren
    if e.get("nrzpass.cipher").is_some() || e.get("nrzpass.meta").is_some() {
        return None;
    }
    let title = e.get_title().unwrap_or("").trim().to_string();
    let username = e.get_username().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let password = e.get_password().filter(|s| !s.is_empty()).map(str::to_string);
    let url = e.get_url().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let notes = e.get("Notes").map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if title.is_empty() && username.is_none() && password.is_none() && url.is_none() && notes.is_none() {
        return None;
    }
    let name = if title.is_empty() {
        url.as_deref().and_then(|u| u.split("://").nth(1)).and_then(|h| h.split('/').next()).map(str::to_string).unwrap_or_else(|| "Ohne Namen".into())
    } else {
        title
    };
    if username.is_none() && password.is_none() && url.is_none() && notes.is_some() {
        return Some(Cipher {
            cipher_type: api::cipher_type::SECURE_NOTE,
            name: Some(name),
            notes,
            edit: true,
            ..Default::default()
        });
    }
    let otp = e.get_raw_otp_value().filter(|s| !s.trim().is_empty()).map(str::to_string);
    Some(Cipher {
        cipher_type: api::cipher_type::LOGIN,
        name: Some(name),
        notes,
        login: Some(CipherLogin {
            username,
            password,
            totp: otp,
            uris: url.map(|u| vec![LoginUri { uri: Some(u), ..Default::default() }]),
            ..Default::default()
        }),
        edit: true,
        ..Default::default()
    })
}

/// Liest eine KeePass-KDBX-Datei (KDBX 3/4) und wandelt sie in nrzPass-Importeintraege um.
pub fn import_kdbx(bytes: &[u8], password: Option<&str>, keyfile: Option<&[u8]>) -> Result<Imported, String> {
    let mut key = DatabaseKey::new();
    if let Some(pw) = password.filter(|p| !p.is_empty()) {
        key = key.with_password(pw);
    }
    if let Some(kf) = keyfile {
        let mut cur = Cursor::new(kf);
        key = key.with_keyfile(&mut cur).map_err(|e| format!("Keyfile nicht lesbar: {e}"))?;
    }
    if key.is_empty() {
        return Err("Bitte das Passwort der KeePass-Datei eingeben (oder eine Keyfile waehlen).".into());
    }
    let db = Database::parse(bytes, key).map_err(|_| "KeePass-Datei laesst sich nicht oeffnen – falsches Passwort oder beschaedigte Datei.".to_string())?;
    let mut out = Imported::default();
    collect(db.root(), &[], true, &mut out);
    Ok(out)
}
