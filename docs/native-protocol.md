# nrzPass Bar – Protokoll zwischen Erweiterung, Native-Host und Menüleisten-App

```
Seite ──content.js/webauthn.js──> Erweiterung (background.js)
      ──chrome.runtime.connectNative("ch.zweers.nrzpass")──> nrzpass-bar --native-host   (stdio, Chromium-Framing: u32 LE Länge + JSON)
      ──Unix-Socket──> nrzPass Bar.app (Menüleiste, Tresor, Touch ID)
```

* Socket: `~/Library/Application Support/nrzPass/bar.sock`, Modus 0600, Verzeichnis 0700. Die App prüft per `LOCAL_PEERCRED`, dass die Gegenstelle dieselbe UID hat.
* Native-Host = dieselbe Binärdatei mit `--native-host`: reicht Nachrichten 1:1 zwischen stdio und Socket weiter (keine Logik, kein Zustand). Er bekommt von Chromium `argv[1] = chrome-extension://<ID>/`; die App erlaubt nur die konfigurierte Erweiterungs-ID und lehnt sonst ab.
* Auf dem Socket und über stdio: ein JSON-Objekt pro Nachricht (Socket: eine Zeile, `\n`-terminiert).
* Anfrage: `{"id":<int>,"method":"...","params":{...}}`; Antwort: `{"id":<int>,"ok":true,"data":...}` oder `{"id":<int>,"ok":false,"kind":"locked|notFound|denied|invalid|notSupported|io|internal","error":"..."}`.
* `denied` = Nutzer hat Touch ID abgebrochen oder abgelehnt. `locked` = nicht angemeldet/Tresor gesperrt und Nutzer hat nicht entsperrt.
* Geheimnisse (Passwörter, TOTP-Codes, Passkey-Signaturen) gibt die App **nur nach einer Touch-ID-Bestätigung pro Vorgang** heraus (Text: „<Aktion> auf <Host>“; Rückfall Geräte-Passwort). Listen ohne Geheimnisse brauchen nur einen entsperrten Tresor; ist er gesperrt, fragt die App selbst per Touch ID.
* Die App prüft bei `credential`/`totp`/`passkey*` selbst, dass der Eintrag zur mitgesandten `url` passt (gleiche Logik wie `Session::list`), nicht dem Aufrufer vertrauen.

## Methoden (`params` → `data`)

| Methode | params | data |
|---|---|---|
| `hello` | `{}` | `{"app":"nrzpass-bar","version","protocol":1}` |
| `status` | `{}` | `{"loggedIn":bool,"locked":bool,"email","server"}` |
| `unlock` | `{}` | wie `status` (Touch ID) |
| `list` | `{"url"}` | `[{record,name,username,uri,hasPassword,hasTotp,passkeys,matches}]` (wie `Session::list`) |
| `credential` | `{"record","url"}` | `{record,user,password}` |
| `totp` | `{"record","url"}` | `{code,remaining}` |
| `passkeys` | `{"rpId","allow":[b64url...]}` | wie `Session::passkeys` |
| `passkeyAssert` | wie `AssertRequest` + `"url"` | wie `AssertResponse` (userVerified immer true nach Touch ID) |
| `passkeyRegister` | wie `CreateRequest` + `"url"` | wie `CreateResponse` ohne `upload` (die App lädt selbst hoch/merkt vor) |
| `saveLogin` | `{"url","username","password","name"?}` | `{"id"}` (Touch ID, verschlüsseln, `POST /api/ciphers`, Tresor aktualisieren) |
| `lock` | `{}` | `{}` |

Die Methoden `list/credential/totp/passkeys/passkeyAssert/passkeyRegister` verwenden die Typen aus `crates/apple-ffi/src/session.rs` (`Session`), damit iOS-Erweiterung und Mac dieselbe Logik teilen.

## Tresor in der App

Anmeldung (Menü „Anmelden…“): Server-URL, E-Mail, Master-Passwort (+ ggf. 2FA-Code) → `prelogin`, `POST /identity/connect/token`, `GET /api/sync` → `shared::build_vault` → `vault.json` unter `~/Library/Application Support/nrzPass/` und Wrap-Key im macOS-Schlüsselbund (Service `ch.zweers.nrzpass.bar`). Entsperren = Touch ID, dann `Session::open_file`. Auto-Sperre nach Inaktivität (Standard 5 Min.) und bei Bildschirmsperre/Ruhezustand. Tokens im Schlüsselbund, Refresh bei Bedarf, Sync alle 5 Min. und nach Änderungen.

## Erweiterungs-ID

Die Chrome/Chromium-Erweiterung hat über das Manifest-Feld `key` (öffentlicher RSA-2048-Schlüssel, `extension/chrome-key.pub`, wird von `scripts/build-extension.sh` und `cargo xtask extension` in `manifest.json` eingetragen) eine feste ID:

```
mgoepkdeedodhmlkfiialnpmgldnffmc
```

(SHA-256 des DER-Public-Keys, erste 16 Bytes, Hex-Ziffern 0–f als a–p.) Native-Messaging-Manifest des Hosts: `"allowed_origins": ["chrome-extension://mgoepkdeedodhmlkfiialnpmgldnffmc/"]`, Name `ch.zweers.nrzpass`. Der private Schlüssel liegt nicht im Repo. Firefox hat keinen `key` und ist nicht angebunden.

## Verhalten der Erweiterung (`extension/native.js`)

* Die App wird nur genutzt, wenn `status` `loggedIn: true` meldet (Ergebnis 3 s zwischengespeichert). Sonst, bei Verbindungsfehlern, `locked`-Fehlern (danach 30 s Pause, damit nicht bei jedem Feld Touch ID erscheint) und für alles Übrige läuft der bisherige WASM-Pfad unverändert.
* `get_logins`/`get_totps` -> `list`, `get_fill` -> `credential`, `get_totp` -> `totp`; Schlüssel aus der App tragen das Präfix `bar:` + `record`, alle anderen Schlüssel gehen nie an die App. Die `url` ist immer `sender.url`.
* `get_fill` liefert `totp: null`; Einmalcodes kommen getrennt über `get_totp` (eigene Touch-ID-Bestätigung).
* Passkeys: Die Prüfung der Optionen (RP-ID gegen Herkunft, öffentliche Endungen, Algorithmus) übernimmt weiter der WASM-Pfad, sein Plan wird sofort verworfen. `passkey_get` -> `passkeys` (keine Treffer: alter Weg), Bestätigung -> `passkeyAssert` mit `clientDataHash` = SHA-256 der von der Erweiterung gebauten `clientDataJSON`. `passkey_create` -> `list` (Ziele) und `passkeys` mit `allow` = `excludeCredentials`, Bestätigung -> `passkeyRegister`; der öffentliche Schlüssel (`publicKey`) wird aus `authenticatorData` gelesen.
* `remember_login` -> `list`; ein Login mit gleichem Benutzernamen gilt als bekannt (kein Passwort-Vergleich, das bräuchte Touch ID), sonst „neu“; `save_pending` -> `saveLogin`.
* Nachricht `native_status` (nur von Erweiterungsseiten): `{connected, active, loggedIn, locked, email, server}`. Der Tooltip des Symbols zeigt „Verbunden mit nrzPass Bar“, solange die App aktiv ist.
* Timeouts: 4 s für `status`, 60 s für alles mit Touch ID; nach einem Verbindungsabbruch frühestens nach 5 s ein neuer Start des Hosts.
