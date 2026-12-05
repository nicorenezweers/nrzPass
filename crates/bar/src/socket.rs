//! Unix-Socket-Server (eine JSON-Zeile pro Nachricht) mit Peer-UID-Pruefung.

use crate::core::{Conn, Core};
use crate::proto;
use serde_json::Value;
use std::io::BufReader;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;

/// UID der Gegenstelle (`getpeereid`, entspricht LOCAL_PEERCRED).
pub fn peer_uid(s: &UnixStream) -> Option<u32> {
    let (mut uid, mut gid) = (0 as libc::uid_t, 0 as libc::gid_t);
    // SAFETY: gueltiger Dateideskriptor, Zeiger auf lokale Variablen
    (unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) } == 0).then_some(uid)
}

pub fn same_user(s: &UnixStream) -> bool {
    // SAFETY: getuid ist immer sicher
    peer_uid(s) == Some(unsafe { libc::getuid() })
}

/// Antwortet auf eine Zeile; ungueltiges JSON ergibt `invalid`.
pub fn answer(core: &Arc<Core>, conn: &mut Conn, line: &str) -> Value {
    match serde_json::from_str::<Value>(line) {
        Ok(v) if v.is_object() => core.handle(conn, &v),
        _ => proto::err(&Value::Null, "invalid", "Anfrage ist kein JSON-Objekt"),
    }
}

pub fn serve_conn(core: Arc<Core>, stream: UnixStream) {
    if !same_user(&stream) {
        return;
    }
    let Ok(mut out) = stream.try_clone() else { return };
    let mut r = BufReader::new(stream);
    let mut conn = Conn::default();
    while let Ok(Some(line)) = proto::read_line(&mut r) {
        if line.trim().is_empty() {
            continue;
        }
        let resp = answer(&core, &mut conn, &line);
        if proto::write_line(&mut out, &resp).is_err() {
            break;
        }
    }
}

/// Bindet den Socket (0600 im 0700-Ordner). `Err` = laeuft schon eine andere Instanz.
pub fn bind(path: &Path) -> Result<UnixListener, String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    if UnixStream::connect(path).is_ok() {
        return Err("nrzPass Bar läuft bereits".into());
    }
    let _ = std::fs::remove_file(path);
    // Der Ordner ist 0700; der Socket wird sofort auf 0600 gesetzt (kein umask: das ist prozessweit)
    let l = UnixListener::bind(path).map_err(|e| format!("Socket {}: {e}", path.display()))?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    Ok(l)
}

pub fn spawn_server(core: Arc<Core>, listener: UnixListener) {
    std::thread::spawn(move || {
        for s in listener.incoming().flatten() {
            let core = core.clone();
            std::thread::spawn(move || serve_conn(core, s));
        }
    });
}
