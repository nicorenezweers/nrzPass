//! Kleiner Ringpuffer der letzten Anfragen und Anmeldeschritte.
//!
//! Zweck: Wenn ein Bitwarden-Client (z. B. die iPhone-App) nur eine allgemeine
//! Fehlermeldung zeigt, laesst sich ueber `/api/nrz/info` nachsehen, welche
//! Requests tatsaechlich ankamen und mit welchem Status sie beantwortet wurden.
//! Es werden keine Passwoerter, Tokens oder Klartexte gespeichert; E-Mail-Adressen
//! werden gekuerzt (`n***@domain`).

use std::collections::VecDeque;
use std::sync::Mutex;

const MAX: usize = 60;

pub struct Diag(Mutex<VecDeque<String>>);

impl Diag {
    pub fn new() -> Diag {
        Diag(Mutex::new(VecDeque::with_capacity(MAX)))
    }

    /// Haengt eine Zeile (UTC-Uhrzeit + Meldung) an; aelteste Eintraege fallen heraus.
    pub fn add(&self, msg: impl AsRef<str>) {
        let stamp = chrono::Utc::now().format("%H:%M:%S");
        let line = format!("{stamp}Z {}", msg.as_ref());
        if let Ok(mut q) = self.0.lock() {
            if q.len() >= MAX {
                q.pop_front();
            }
            q.push_back(line);
        }
    }

    pub fn snapshot(&self) -> Vec<String> {
        self.0.lock().map(|q| q.iter().cloned().collect()).unwrap_or_default()
    }
}

/// E-Mail fuer die Diagnose kuerzen: erstes Zeichen + Domain.
pub fn mask_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let first = local.chars().next().map(|c| c.to_string()).unwrap_or_default();
            format!("{first}***@{domain}")
        }
        None => "***".into(),
    }
}
