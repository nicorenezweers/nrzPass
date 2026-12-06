//! `--native-host`: Chromium-stdio <-> Unix-Socket, ohne eigene Logik.

use crate::proto;
use crate::store::{socket_path, support_dir};
use serde_json::{json, Value};
use std::io::{self, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

/// Erweiterungs-Adresse aus den Argumenten (Chromium: `argv[1] = chrome-extension://<ID>/`).
pub fn origin_from_args(args: &[String]) -> Option<String> {
    args.iter().skip(1).find(|a| a.starts_with("chrome-extension://")).cloned()
}

pub fn is_host_mode(args: &[String]) -> bool {
    args.get(1).is_some_and(|a| a == "--native-host" || a.starts_with("chrome-extension://"))
}

/// Startet die App, falls sie nicht laeuft: im Bundle per `open`, sonst die Binaerdatei selbst.
fn launch_app() {
    let Ok(exe) = std::env::current_exe() else { return };
    let s = exe.to_string_lossy().to_string();
    let mut cmd = match s.find(".app/Contents/MacOS/") {
        Some(i) => {
            let mut c = std::process::Command::new("open");
            c.arg("-g").arg(&s[..i + 4]);
            c
        }
        None => std::process::Command::new(&exe),
    };
    let _ = cmd.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn();
}

fn connect(sock: &Path, wait: Duration) -> io::Result<UnixStream> {
    let start = Instant::now();
    let mut launched = false;
    loop {
        match UnixStream::connect(sock) {
            Ok(s) => return Ok(s),
            Err(e) if start.elapsed() >= wait => return Err(e),
            Err(_) => {
                if !launched {
                    launch_app();
                    launched = true;
                }
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

fn reply_error(out: &mut impl Write, id: &Value, kind: &str, msg: &str) {
    let _ = proto::write_frame(out, proto::err(id, kind, msg).to_string().as_bytes());
}

/// Hauptschleife; gibt den Exit-Code zurueck.
pub fn run(args: &[String]) -> i32 {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    let sock = socket_path(&support_dir());
    let stream = match connect(&sock, Duration::from_secs(10)) {
        Ok(s) => s,
        Err(_) => {
            // Erste Anfrage trotzdem beantworten, damit die Erweiterung einen Grund sieht
            let id = proto::read_frame(&mut stdin).ok().flatten().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v.get("id").cloned()).unwrap_or(Value::Null);
            reply_error(&mut stdout, &id, "io", "nrzPass Bar läuft nicht und ließ sich nicht starten");
            return 1;
        }
    };
    let mut sock_out = stream.try_clone().expect("Socket");
    let mut sock_in = BufReader::new(stream);
    // Ausweis: die App prueft die Erweiterungs-ID und merkt sich das fuer diese Verbindung
    let Some(origin) = origin_from_args(args) else {
        reply_error(&mut stdout, &Value::Null, "denied", "Aufruf ohne Erweiterungs-Adresse");
        return 2;
    };
    let hello = json!({ "id": 0, "method": "hello", "params": { "origin": origin } });
    let ok = proto::write_line(&mut sock_out, &hello).is_ok()
        && proto::read_line(&mut sock_in).ok().flatten().and_then(|l| serde_json::from_str::<Value>(&l).ok()).is_some_and(|v| v["ok"] == true);
    if !ok {
        let id = proto::read_frame(&mut stdin).ok().flatten().and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|v| v.get("id").cloned()).unwrap_or(Value::Null);
        reply_error(&mut stdout, &id, "denied", "Diese Erweiterung ist in nrzPass Bar nicht eingetragen");
        return 3;
    }
    loop {
        let msg = match proto::read_frame(&mut stdin) {
            Ok(Some(m)) => m,
            _ => return 0,
        };
        // Eine Zeile pro Nachricht: Zeilenumbrueche im JSON entfernen
        let one_line = serde_json::from_slice::<Value>(&msg).map(|v| v.to_string()).unwrap_or_default();
        let id = serde_json::from_str::<Value>(&one_line).ok().and_then(|v| v.get("id").cloned()).unwrap_or(Value::Null);
        let resp = proto::write_line(&mut sock_out, &serde_json::from_str::<Value>(&one_line).unwrap_or(Value::Null)).ok().and_then(|_| proto::read_line(&mut sock_in).ok().flatten());
        match resp {
            Some(line) => {
                if proto::write_frame(&mut stdout, line.as_bytes()).is_err() {
                    return 0;
                }
            }
            None => {
                reply_error(&mut stdout, &id, "io", "Verbindung zu nrzPass Bar verloren");
                return 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_detection() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(is_host_mode(&a(&["bar", "--native-host"])));
        assert!(is_host_mode(&a(&["bar", "chrome-extension://abc/"])));
        assert!(!is_host_mode(&a(&["bar"])));
        assert_eq!(origin_from_args(&a(&["bar", "chrome-extension://abc/", "--parent-window=0"])).as_deref(), Some("chrome-extension://abc/"));
        assert_eq!(origin_from_args(&a(&["bar", "--native-host"])), None);
    }
}
