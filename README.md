# nrzPass – Umbrel-Paket

Dieser Zweig enthält nur fertige Dateien für die Umbrel-App `nrz-pass` (nrzStore). Der
Quellcode liegt auf `main`.

| Datei | Inhalt |
|---|---|
| `nrzpass-<arch>.gz` | Server mit eingebettetem Web-Tresor, amd64/arm64 (glibc) |
| `downloads/nrzPass-macOS.dmg` | macOS-App (Tauri, Universal) |
| `downloads/nrzPass-chrome.zip` | Browser-Erweiterung für Chrome, Edge, Brave, Arc |
| `downloads/nrzPass-firefox.zip` | Browser-Erweiterung für Firefox |
| `updates/nrzPass.app.tar.gz` (+ `.sig`) | signiertes Update-Paket der macOS-App |
| `latest.json` | Update-Info für die macOS-App (Tauri-Updater) |
| `update.json` | Update-Info für die Browser-Erweiterung |
| `SHA256SUMS` | Prüfsummen |

Stand: nrzPass 1.3.6, gebaut aus c75fd11 (HTTPS-Eingang mit eigener CA und iOS-Profil fuer die Bitwarden-App auf Port 8491, dazu 1.3.5-Diagnose).
