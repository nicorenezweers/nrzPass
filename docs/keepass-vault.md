# nrzPass-Architektur: KeePass-Tresore, Zero-Knowledge und Post-Quantum

## Datenspeicherung ohne SQL-Datenbank

nrzPass speichert pro Benutzer:

| Datei | Inhalt |
|---|---|
| `DATA_DIR/vaults/<user-id>.kdbx` | Der komplette Tresor als echte **KeePass-KDBX-4-Datei** (AES-256, Argon2id, ChaCha20-Innenverschluesselung). Enthaelt Ordner und Bitwarden-Eintraege (Ciphers) als geschuetzte Felder. |
| `DATA_DIR/accounts/<user-id>.json` | Kontometadaten: Argon2id-Hash des Login-Secrets, KDF-Parameter, Geraete, Tokens (nur als SHA-256), Ereignisprotokoll, verknuepfte Konten, TOTP (mit Server-Schluessel versiegelt). |
| `DATA_DIR/db.key` | Server-Schluessel (oder `NRZPASS_SEED`/`NRZPASS_DB_KEY` aus der Umgebung). |

Es gibt keine Turso-/SQLite-Datenbank mehr im Betrieb. Die frueher genutzte `DATA_DIR/nrzpass.db`
wird nur noch einmalig gelesen und als Backup liegen gelassen.

## Automatische Migration beim ersten Login

1. Beim Serverstart wird eine vorhandene `nrzpass.db` gelesen und fuer jeden Benutzer eine
   KDBX-Datei mit seinen Ordnern/Eintraegen angelegt (zunaechst mit einem zufaelligen
   Uebergangsschluessel, damit bestehende Sitzungen/Refresh-Tokens weiter funktionieren).
2. Sobald sich der Benutzer mit seinem Master-Passwort anmeldet, wird der Tresor mit dem aus
   dem Master-Passwort abgeleiteten Schluessel neu verschluesselt (`legacy_pending` wird
   entfernt). Ab dann ist die Datenbank mit dem Master-Passwort geschuetzt.
3. Neue Konten erhalten ihre KDBX-Datei direkt bei der Registrierung.

## Zero-Knowledge

- Der Client ver-/entschluesselt alle Tresor-Inhalte selbst (Bitwarden-EncStrings:
  AES-256-CBC + HMAC-SHA256, Schluessel per Argon2id/PBKDF2 aus dem Master-Passwort).
  Der Server sieht weder Master-Passwort noch Benutzerschluessel noch Klartext.
- Die KDBX-Aussenschicht ist zusaetzlich mit einem Argon2id-Schluessel (32 MiB, 2 Durchlaeufe,
  eigenes Kontosalz) geschuetzt, der aus dem Login-Secret (`masterPasswordHash`) abgeleitet wird.
  Dieses Secret sendet der Bitwarden-Client ohnehin bei der Anmeldung; es laesst sich nicht auf
  das Master-Passwort oder den Benutzerschluessel zurueckrechnen. Der Schluessel wird mit dem
  Server-Schluessel (XChaCha20-Poly1305) versiegelt in der Kontodatei abgelegt.
- Passwortwechsel: Der Client sendet das neue Login-Secret; der Server schluesselt die KDBX-Datei
  mit neuem Salz und neuem Schluessel neu verschluesselt und meldet alle Geraete ab.
- KeePass-Import laeuft vollstaendig im Client (Web-Tresor/WASM): die .kdbx-Datei wird lokal mit
  dem KeePass-Passwort geoeffnet, in Eintraege umgewandelt und verschluesselt hochgeladen.
  Die KDBX-Datei und das KeePass-Passwort verlassen das Geraet nie.

## Bitwarden-Client-Kompatibilitaet (auch iPhone)

Die Login-Antwort enthaelt `UserDecryptionOptions.masterPasswordUnlock` mit KDF,
`masterKeyWrappedUserKey` und Salz (wie Vaultwarden ab 2026). Ohne dieses Feld zeigen aktuelle
Bitwarden-Apps (iOS 2026.2+) „This is not a recognized Bitwarden server". Zusaetzlich werden
`/api/config` mit aktueller Version, `/api/devices/knowndevice`, `/api/settings/domains` sowie
leere Listen fuer Collections/Organisationen/Sends/Policies bedient.

## Post-Quantum

- TLS laeuft ueber aws-lc-rs mit `prefer-post-quantum`: hybrider Schluesselaustausch
  **X25519MLKEM768** (ML-KEM-768 + X25519), auch fuer ausgehende Verbindungen.
- Tresor-Inhalte (Bitwarden EncStrings) sind AES-256-CBC + HMAC-SHA256; der KDBX-Aussenlayer
  nutzt AES-256/ChaCha20. Die symmetrische Verschluesselung ist gegen Quantenangriffe
  (Grover) ausreichend dimensioniert; asymmetrische Verfahren im Tresor (RSA/ECDSA fuer
  Passkeys/Organisationen) werden bei Bedarf spaeter auf hybride PQ-Signaturen umgestellt.
