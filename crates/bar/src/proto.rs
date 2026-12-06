//! Framing und Antwortformat (siehe docs/native-protocol.md).
//!
//! * stdio (Chromium Native Messaging): u32 little endian Laenge + JSON.
//! * Unix-Socket: ein JSON-Objekt pro Zeile.

use serde_json::{json, Value};
use std::io::{self, BufRead, Read, Write};

/// Obergrenze fuer eine Nachricht (Schutz vor Speicherhunger).
pub const MAX_MESSAGE: usize = 8 * 1024 * 1024;

/// Liest eine Chromium-Nachricht; `None` bei sauberem Ende des Stroms.
pub fn read_frame<R: Read>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let n = u32::from_le_bytes(len) as usize;
    if n > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Nachricht zu gross"));
    }
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

pub fn write_frame<W: Write>(w: &mut W, data: &[u8]) -> io::Result<()> {
    w.write_all(&(data.len() as u32).to_le_bytes())?;
    w.write_all(data)?;
    w.flush()
}

/// Liest eine Zeile (ohne `\n`); `None` bei Ende des Stroms.
pub fn read_line<R: BufRead>(r: &mut R) -> io::Result<Option<String>> {
    let mut buf = Vec::new();
    let n = r.by_ref().take(MAX_MESSAGE as u64 + 1).read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_MESSAGE {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Nachricht zu gross"));
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    String::from_utf8(buf).map(Some).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "Kein UTF-8"))
}

pub fn write_line<W: Write>(w: &mut W, v: &Value) -> io::Result<()> {
    let mut s = v.to_string();
    s.push('\n');
    w.write_all(s.as_bytes())?;
    w.flush()
}

pub fn ok(id: &Value, data: Value) -> Value {
    json!({ "id": id, "ok": true, "data": data })
}

pub fn err(id: &Value, kind: &str, message: &str) -> Value {
    json!({ "id": id, "ok": false, "kind": kind, "error": message })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_roundtrip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"{\"a\":1}").unwrap();
        write_frame(&mut buf, b"{}").unwrap();
        assert_eq!(&buf[..4], &[7, 0, 0, 0]);
        let mut r = io::Cursor::new(buf);
        assert_eq!(read_frame(&mut r).unwrap().unwrap(), b"{\"a\":1}");
        assert_eq!(read_frame(&mut r).unwrap().unwrap(), b"{}");
        assert!(read_frame(&mut r).unwrap().is_none());
    }

    #[test]
    fn frame_limits() {
        let mut r = io::Cursor::new(vec![0xff, 0xff, 0xff, 0xff]);
        assert!(read_frame(&mut r).is_err());
        // abgeschnittener Rumpf ist ein Fehler, kein sauberes Ende
        let mut r = io::Cursor::new(vec![5, 0, 0, 0, b'x']);
        assert!(read_frame(&mut r).is_err());
    }

    #[test]
    fn lines() {
        let mut r = io::BufReader::new(&b"{\"id\":1}\r\n\n{\"id\":2}"[..]);
        assert_eq!(read_line(&mut r).unwrap().unwrap(), "{\"id\":1}");
        assert_eq!(read_line(&mut r).unwrap().unwrap(), "");
        assert_eq!(read_line(&mut r).unwrap().unwrap(), "{\"id\":2}");
        assert!(read_line(&mut r).unwrap().is_none());
    }

    #[test]
    fn answers() {
        let id = json!(3);
        assert_eq!(ok(&id, json!({"x": 1})), json!({"id":3,"ok":true,"data":{"x":1}}));
        assert_eq!(err(&id, "denied", "Nein")["kind"], "denied");
    }
}
