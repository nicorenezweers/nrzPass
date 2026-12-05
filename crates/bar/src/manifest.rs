//! Native-Messaging-Manifest `ch.zweers.nrzpass.json` fuer Chromium-Browser.

use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const HOST_NAME: &str = "ch.zweers.nrzpass";

/// Browser-Ordner relativ zu `~/Library/Application Support` (Helium wird immer angelegt).
const BROWSERS: &[(&str, bool)] = &[
    ("net.imput.helium", true),
    ("Google/Chrome", false),
    ("Chromium", false),
    ("BraveSoftware/Brave-Browser", false),
    ("Microsoft Edge", false),
    ("Arc/User Data", false),
];

pub fn manifest(exe: &Path, ids: &[String]) -> Value {
    json!({
        "name": HOST_NAME,
        "description": "nrzPass Bar: Tresor-Zugriff für die nrzPass-Browsererweiterung",
        "path": exe.to_string_lossy(),
        "type": "stdio",
        "allowed_origins": ids.iter().map(|i| format!("chrome-extension://{i}/")).collect::<Vec<_>>(),
    })
}

/// Zielordner (`NativeMessagingHosts`); vorhandene Browser, Helium immer.
pub fn targets(app_support: &Path, only_existing: bool) -> Vec<PathBuf> {
    BROWSERS
        .iter()
        .map(|(dir, always)| (app_support.join(dir), *always))
        .filter(|(base, always)| {
            if only_existing {
                base.join("NativeMessagingHosts").join(format!("{HOST_NAME}.json")).exists()
            } else {
                *always || base.is_dir()
            }
        })
        .map(|(base, _)| base.join("NativeMessagingHosts"))
        .collect()
}

/// Schreibt das Manifest in alle Zielordner; gibt die geschriebenen Dateien zurueck.
/// `only_existing`: nur bereits vorhandene Manifeste auffrischen (z. B. nach Verschieben der App).
pub fn install(app_support: &Path, exe: &Path, ids: &[String], only_existing: bool) -> Result<Vec<PathBuf>, String> {
    if ids.is_empty() {
        return Err("Keine Erweiterungs-ID eingetragen".into());
    }
    let body = serde_json::to_vec_pretty(&manifest(exe, ids)).unwrap_or_default();
    let mut out = Vec::new();
    for dir in targets(app_support, only_existing) {
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let file = dir.join(format!("{HOST_NAME}.json"));
        std::fs::write(&file, &body).map_err(|e| format!("{}: {e}", file.display()))?;
        out.push(file);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "abcdefghijklmnopabcdefghijklmnop";

    #[test]
    fn manifest_content() {
        let m = manifest(Path::new("/Applications/nrzPass Bar.app/Contents/MacOS/nrzpass-bar"), &[ID.into()]);
        assert_eq!(m["name"], "ch.zweers.nrzpass");
        assert_eq!(m["type"], "stdio");
        assert_eq!(m["path"], "/Applications/nrzPass Bar.app/Contents/MacOS/nrzpass-bar");
        assert_eq!(m["allowed_origins"], json!([format!("chrome-extension://{ID}/")]));
    }

    #[test]
    fn install_targets() {
        let tmp = tempfile::tempdir().unwrap();
        let exe = Path::new("/x/nrzpass-bar");
        assert!(install(tmp.path(), exe, &[], false).is_err());
        // nur Helium (immer) und Chrome (Ordner existiert)
        std::fs::create_dir_all(tmp.path().join("Google/Chrome")).unwrap();
        let files = install(tmp.path(), exe, &[ID.into()], false).unwrap();
        assert_eq!(files.len(), 2);
        assert!(tmp.path().join("net.imput.helium/NativeMessagingHosts/ch.zweers.nrzpass.json").exists());
        assert!(!tmp.path().join("Chromium").exists());
        // Auffrischen: nur vorhandene Manifeste, neuer Pfad
        let files = install(tmp.path(), Path::new("/neu/nrzpass-bar"), &[ID.into()], true).unwrap();
        assert_eq!(files.len(), 2);
        let v: Value = serde_json::from_slice(&std::fs::read(&files[0]).unwrap()).unwrap();
        assert_eq!(v["path"], "/neu/nrzpass-bar");
    }
}
