# nrzPass

![nrzPass](docs/screenshot.png)

**English** — A Rust-powered password manager with a KeePass-KDBX-4 backend (one encrypted database per user), zero-knowledge encryption, post-quantum TLS and Bitwarden/Vaultwarden-compatible API – including the official Bitwarden apps (e.g. iPhone).

**Deutsch** — Ein in Rust geschriebener Passwort-Manager: Web-Tresor (Leptos), Server (axum), macOS-App (Tauri), Browser-Erweiterung und iOS-Autofill. Tresore liegen pro Benutzer als echte KeePass-`.kdbx`-Datei (KDBX 4) auf dem Server.

**Español** — Un gestor de contraseñas escrito en Rust.

## Sicherheit & Architektur

- **Zero-Knowledge:** Alle Eintraege werden im Client verschluesselt (Bitwarden-EncStrings: AES-256-CBC + HMAC-SHA256, Argon2id/PBKDF2). Der Server sieht nie Master-Passwort, Benutzerschluessel oder Klartext.
- **KeePass-Tresore statt SQL-Datenbank:** Pro Benutzer gibt es `DATA_DIR/vaults/<id>.kdbx` (KDBX 4, AES-256, Argon2id, ChaCha20). Die KDBX-Aussenschicht wird mit einem Argon2id-Schluessel geschuetzt, der aus dem Login-Secret des Master-Passworts abgeleitet wird.
- **Automatische Migration:** Eine bestehende `nrzpass.db` wird beim Serverstart uebernommen; beim ersten Login mit dem Master-Passwort wird der Tresor auf den Master-Passwort-Schluessel umgeschluesselt. Die alte Datei bleibt als Backup liegen.
- **KeePass-Import:** Bestehende KeePass-`.kdbx`-Datenbanken lassen sich im Web-Tresor unter *Einstellungen → Importieren* hinzufuegen. Das Entschluesseln und Umwandeln passiert lokal im Browser (WASM), die Datei verlaesst das Geraet nicht.
- **Bitwarden-Clients (auch iPhone/Android):** Das Access-Token ist ein Bitwarden-kompatibles JWT (`sub`, `email`, `exp`, `premium`, `amr`), `/api/config` liefert `server: null`, Prelogin liefert `kdfSettings` + `salt` (SDK-Prelogin, auch unter `/api/accounts/prelogin/password`), Login und `/api/sync` liefern `masterPasswordUnlock` / `userDecryption`. `/api/nrz/info` enthaelt zusaetzlich `recent`: die letzten Anmeldeschritte (Prelogin, Token, Sync) mit Status, Dauer und User-Agent, ohne Passwoerter, Tokens oder Klartext. Zusaetzliche Endpunkte wie `/api/devices/knowndevice` (Query oder Header `X-Request-Email`/`X-Device-Identifier`), `/api/devices`, Push-Token (`/api/devices/identifier/{id}/token`, ohne echten Push), `/api/auth-requests`, `/api/emergency-access/*`, `/api/ciphers/{id}/partial` (Favorit/Ordner in der App), `/api/settings/domains`, leere Collections/Organisationen werden bedient. Fehlgeschlagene API-Anfragen landen ebenfalls in `recent`.
- **HTTPS fuer die Bitwarden-App:** Auf Wunsch (Umbrel: Port 8491, `NRZPASS_TLS_PORT`) oeffnet nrzPass einen zusaetzlichen TLS-Eingang mit eigener, stabiler Zertifizierungsstelle (`DATA_DIR/tls/ca.pem`) und ECDSA-Serverzertifikat fuer die Namen aus `NRZPASS_TLS_NAMES` (Standard `nrzserver.netbird.cloud,localhost`). iOS blockiert seit Version 17 unverschluesselte Verbindungen zu eigenen Servern (App Transport Security), deshalb braucht die iPhone-App `https://<name>:8491`. CA und iOS-Profil liegen unter `/nrzpass-ca.crt` und `/nrzpass.mobileconfig` (bzw. `/api/nrz/ca.crt`, `/api/nrz/ca.mobileconfig`).
- **Post-Quantum:** TLS mit hybridem X25519MLKEM768 (aws-lc-rs, `prefer-post-quantum`), auch auf dem HTTPS-Eingang.

Details: [docs/keepass-vault.md](docs/keepass-vault.md)
