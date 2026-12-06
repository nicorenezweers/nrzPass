# nrzPass für iPhone (iOS 17+)

SwiftUI-App plus AutoFill-Erweiterung (Passwörter, Passkeys, Einmalcodes). Die ganze Kryptografie
(Schlüsselableitung, Entschlüsselung, Passkey-Signaturen, TOTP) steckt in Rust
(`crates/apple-ffi`, C-Schnittstelle `include/nrzpass_apple.h`); Swift macht nur Oberfläche und HTTP.

## Voraussetzungen

- Mac mit **Xcode 16 oder neuer** (iOS-SDK; für Einmalcodes/iOS-18-APIs nötig)
- **Apple-Developer-Konto** (bezahlt): App Group `group.ch.zweers.nrzpass`, Schlüsselbund-Gruppe und die
  AutoFill-Berechtigung funktionieren nur mit Signatur. Ohne Konto startet die App, kann aber weder
  Tresor teilen noch Schlüsselbund nutzen.
- Rust (`rustup`) mit iOS-Zielen: `rustup target add aarch64-apple-ios aarch64-apple-ios-sim`
- XcodeGen: `brew install xcodegen`

## Bauen

```sh
cd apple
# Team-ID in project.yml eintragen (settings.base.DEVELOPMENT_TEAM) oder später in Xcode wählen
xcodegen generate
open NrzPass.xcodeproj
```

In Xcode: bei beiden Targets (NrzPass, NrzPassAutoFill) unter *Signing & Capabilities* das Team wählen;
die App Group `group.ch.zweers.nrzpass` muss in beiden aktiv sein (steht schon in den Entitlements).
Dann Ziel *NrzPass* und das iPhone wählen und starten.

Die Rust-Bibliothek baut eine Build-Phase automatisch (`scripts/build-rust.sh`:
`cargo build -p nrzpass-apple-ffi --release --target aarch64-apple-ios` bzw. `-sim` für den Simulator)
und legt `libnrzpass_apple_ffi.a` nach `apple/build/rust/<plattform>/`. Die Modulemap
(`crates/apple-ffi/include/module.modulemap`, Modul `NrzPassCore`) wird über `SWIFT_INCLUDE_PATHS` gefunden.
Der erste Build dauert wegen Rust einige Minuten.

## Auf dem iPhone aktivieren

1. nrzPass öffnen, Server-Adresse, E-Mail und Master-Passwort eingeben (bei 2FA danach den Code).
2. **Einstellungen → Passwörter → Passwortoptionen** (iOS 17: *Einstellungen → Allgemein → AutoFill & Passwörter*)
   und **nrzPass** einschalten. In der App: Zahnrad → *Einstellungen öffnen* (ab iOS 18).
3. Beim Befüllen fragt iOS nach Face ID; der Tresorschlüssel liegt im Schlüsselbund mit `.userPresence`.

Passkeys, die die Erweiterung anlegt, werden lokal gespeichert und beim nächsten Abgleich in der App
hochgeladen (`nrzPass/pending/` in der App Group).

## Hinweise

- Version in `project.yml` (`MARKETING_VERSION`) ist ein Platzhalter und nicht mit den Rust-Crates gekoppelt.
- Ungetestet: Das Projekt wurde ohne Xcode geschrieben (nur Swift-Syntax und Rust-Tests geprüft).
  Beim ersten Build können Anpassungen an Framework-Signaturen nötig sein.
