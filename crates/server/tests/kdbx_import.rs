//! KeePass-KDBX-Import: Datei -> nrzPass-Eintraege (laeuft sonst im Browser-WASM).

use keepass::db::{fields, Database};
use keepass::DatabaseKey;

fn sample_kdbx() -> Vec<u8> {
    let mut db = Database::new();
    let _ = db.upgrade();
    {
        let mut root = db.root_mut();
        root.name = "Mein Tresor".into();
        let mut grp = root.add_group();
        grp.name = "Arbeit".into();
        let mut e = grp.add_entry();
        e.set_unprotected(fields::TITLE, "GitHub");
        e.set_unprotected(fields::USERNAME, "nico");
        e.set_protected(fields::PASSWORD, "geheim!");
        e.set_unprotected(fields::URL, "https://github.com/login");
        e.set_unprotected(fields::NOTES, "Notiz");
    }
    {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected(fields::TITLE, "Nur Notiz");
        e.set_unprotected(fields::NOTES, "Eine geheime Notiz");
    }
    let mut out = Vec::new();
    db.save(&mut out, DatabaseKey::new().with_password("kdbx-passwort")).unwrap();
    out
}

#[test]
fn import_keepass_database() {
    let bytes = sample_kdbx();
    assert_eq!(&bytes[..4], &[0x03, 0xd9, 0xa2, 0x9a]);
    // falsches Passwort
    assert!(nrzpass_core::kdbx::import_kdbx(&bytes, Some("falsch"), None).is_err());
    // ohne Passwort
    assert!(nrzpass_core::kdbx::import_kdbx(&bytes, None, None).is_err());
    let imp = nrzpass_core::kdbx::import_kdbx(&bytes, Some("kdbx-passwort"), None).unwrap();
    assert_eq!(imp.items.len(), 2);
    let gh = imp.items.iter().position(|c| c.name.as_deref() == Some("GitHub")).unwrap();
    assert_eq!(imp.folder_of[gh].as_deref(), Some("Arbeit"));
    let login = imp.items[gh].login.as_ref().unwrap();
    assert_eq!(login.username.as_deref(), Some("nico"));
    assert_eq!(login.password.as_deref(), Some("geheim!"));
    assert_eq!(login.uris.as_ref().unwrap()[0].uri.as_deref(), Some("https://github.com/login"));
    let note = imp.items.iter().find(|c| c.name.as_deref() == Some("Nur Notiz")).unwrap();
    assert_eq!(note.cipher_type, 2);
    assert_eq!(note.notes.as_deref(), Some("Eine geheime Notiz"));
}
