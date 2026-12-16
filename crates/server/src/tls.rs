//! TLS fuer ausgehende Verbindungen (Vaultwarden-Proxy, Update-Pruefung).
//!
//! rustls nutzt hier aws-lc-rs statt ring. Damit wird als erstes der hybride
//! Post-Quanten-Schluesselaustausch **X25519MLKEM768** (X25519 + ML-KEM-768, FIPS 203)
//! angeboten: Mitgeschnittener Verkehr bleibt auch gegen spaetere Quantencomputer geschuetzt
//! ("harvest now, decrypt later"). Server ohne ML-KEM bekommen weiterhin X25519.

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::path::Path;
use std::sync::Arc;
use time::{Duration, OffsetDateTime};

/// Installiert aws-lc-rs als Standard-Kryptoanbieter von rustls (einmal pro Prozess).
/// Muss vor dem ersten `reqwest::Client::builder().build()` laufen.
pub fn install_pq_provider() {
    // Fehler heisst nur: schon installiert (z. B. mehrfacher Aufruf in Tests).
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Ergebnis der HTTPS-Einrichtung: TLS-Akzeptor fuer den HTTPS-Port und die lokale CA.
pub struct TlsServer {
    pub acceptor: tokio_rustls::TlsAcceptor,
    /// CA-Zertifikat als PEM (zum Installieren auf dem Telefon).
    pub ca_pem: String,
    /// CA-Zertifikat als DER (fuer das Apple-Konfigurationsprofil).
    pub ca_der: Vec<u8>,
}

/// Liest das DER aus einem PEM-Zertifikat (nur der erste Block).
fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    let mut b64 = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let l = line.trim();
        if l.starts_with("-----BEGIN") {
            inside = true;
            continue;
        }
        if l.starts_with("-----END") {
            break;
        }
        if inside {
            b64.push_str(l);
        }
    }
    base64::engine::general_purpose::STANDARD.decode(b64).map_err(|e| e.to_string())
}

/// Laedt die lokale CA aus `<data_dir>/tls/` oder erzeugt sie beim ersten Start.
fn load_or_create_ca(dir: &Path) -> Result<(String, Issuer<'static, KeyPair>), String> {
    let cert_path = dir.join("ca.pem");
    let key_path = dir.join("ca.key.pem");
    if let (Ok(cert_pem), Ok(key_pem)) = (std::fs::read_to_string(&cert_path), std::fs::read_to_string(&key_path)) {
        let key = KeyPair::from_pem(&key_pem).map_err(|e| format!("CA-Schluessel: {e}"))?;
        let issuer = Issuer::from_ca_cert_pem(&cert_pem, key).map_err(|e| format!("CA-Zertifikat: {e}"))?;
        return Ok((cert_pem, issuer));
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("TLS-Verzeichnis: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, "nrzPass Local CA");
    params.distinguished_name.push(DnType::OrganizationName, "nrzPass");
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature, KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(3650);
    let key = KeyPair::generate().map_err(|e| e.to_string())?;
    let cert = params.self_signed(&key).map_err(|e| e.to_string())?;
    let cert_pem = cert.pem();
    let key_pem = key.serialize_pem();
    std::fs::write(&cert_path, &cert_pem).map_err(|e| e.to_string())?;
    std::fs::write(&key_path, &key_pem).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&cert_path, std::fs::Permissions::from_mode(0o644));
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    let key = KeyPair::from_pem(&key_pem).map_err(|e| e.to_string())?;
    let issuer = Issuer::from_ca_cert_pem(&cert_pem, key).map_err(|e| e.to_string())?;
    Ok((cert_pem, issuer))
}

/// Erzeugt (bei jedem Start neu) ein Serverzertifikat fuer `names`, signiert von der lokalen CA,
/// und baut daraus die rustls-Konfiguration. Bevorzugt weiterhin X25519MLKEM768.
pub fn setup(names: &[String], data_dir: &Path) -> Result<TlsServer, String> {
    if names.is_empty() {
        return Err("keine Namen fuer das TLS-Zertifikat konfiguriert (NRZPASS_TLS_NAMES)".into());
    }
    install_pq_provider();
    let dir = data_dir.join("tls");
    let (ca_pem, issuer) = load_or_create_ca(&dir)?;
    let ca_der = pem_to_der(&ca_pem)?;

    let mut params = CertificateParams::new(names.to_vec()).map_err(|e| e.to_string())?;
    params.distinguished_name.push(DnType::CommonName, names[0].clone());
    params.use_authority_key_identifier_extension = true;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let now = OffsetDateTime::now_utc();
    params.not_before = now - Duration::days(1);
    params.not_after = now + Duration::days(365);
    let leaf_key = KeyPair::generate().map_err(|e| e.to_string())?;
    let leaf = params.signed_by(&leaf_key, &issuer).map_err(|e| e.to_string())?;

    let chain = vec![leaf.der().clone(), CertificateDer::from(ca_der.clone())];
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
    let cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key_der)
        .map_err(|e| format!("TLS-Konfiguration: {e}"))?;
    Ok(TlsServer {
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(cfg)),
        ca_pem,
        ca_der,
    })
}

/// Apple-Konfigurationsprofil (mobileconfig), das die lokale CA auf einem iPhone/iPad
/// installiert. die volle Vertrauensstellung muss danach in den Einstellungen unter
/// "Informationen -> Zertifikatsvertrauen" aktiviert werden.
pub fn mobileconfig(ca_der: &[u8], uuid_payload: &str, uuid_profile: &str) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(ca_der);
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>nrzpass-ca.cer</string>
      <key>PayloadContent</key>
      <data>{b64}</data>
      <key>PayloadDescription</key>
      <string>nrzPass Root-CA (HTTPS fuer Bitwarden-Apps)</string>
      <key>PayloadDisplayName</key>
      <string>nrzPass CA</string>
      <key>PayloadIdentifier</key>
      <string>ch.zweers.nrzpass.ca</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>{uuid_payload}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Vertraut der lokalen nrzPass-Zertifizierungsstelle, damit die Bitwarden-App den eigenen Server ueber HTTPS erreicht.</string>
  <key>PayloadDisplayName</key>
  <string>nrzPass CA</string>
  <key>PayloadIdentifier</key>
  <string>ch.zweers.nrzpass.profile</string>
  <key>PayloadOrganization</key>
  <string>nrzPass</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{uuid_profile}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"#
    )
}

/// axum-Listener, der jede Verbindung annimmt und vor der Uebergabe an axum den TLS-Handshake
/// ausfuehrt (fuer den HTTPS-Port neben dem normalen HTTP-Port).
pub struct TlsListener {
    pub inner: tokio::net::TcpListener,
    pub acceptor: tokio_rustls::TlsAcceptor,
}

/// Peer-Adresse eines TLS-Clients (eigener Typ, damit axum sie als ConnectInfo durchreicht).
#[derive(Clone, Copy, Debug)]
pub struct PeerAddr(pub std::net::SocketAddr);

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, TlsListener>> for PeerAddr {
    fn connect_info(stream: axum::serve::IncomingStream<'_, TlsListener>) -> Self {
        *stream.remote_addr()
    }
}

impl axum::serve::Listener for TlsListener {
    type Io = tokio_rustls::server::TlsStream<tokio::net::TcpStream>;
    type Addr = PeerAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    let acceptor = self.acceptor.clone();
                    match acceptor.accept(stream).await {
                        Ok(tls) => return (tls, PeerAddr(addr)),
                        Err(e) => {
                            let _ = e;
                            continue;
                        }
                    }
                }
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.inner.local_addr().map(PeerAddr)
    }
}

#[cfg(test)]
mod tests {
    use rustls::NamedGroup;

    #[test]
    fn pq_hybrid_is_preferred() {
        super::install_pq_provider();
        let p = rustls::crypto::CryptoProvider::get_default().expect("Anbieter installiert");
        assert_eq!(p.kx_groups.first().map(|g| g.name()), Some(NamedGroup::X25519MLKEM768));
        // Fallback fuer Gegenstellen ohne ML-KEM bleibt vorhanden
        assert!(p.kx_groups.iter().any(|g| g.name() == NamedGroup::X25519));
    }

    /// Echter Handshake gegen Cloudflare (meldet die ausgehandelte Gruppe zurueck).
    /// `cargo test -p nrzpass-server tls -- --ignored`
    #[tokio::test]
    #[ignore = "braucht Internet"]
    async fn live_handshake_uses_mlkem() {
        super::install_pq_provider();
        let body = reqwest::Client::new()
            .get("https://pq.cloudflareresearch.com/cdn-cgi/trace")
            .send()
            .await
            .expect("Verbindung")
            .text()
            .await
            .expect("Antwort");
        assert!(body.contains("kex=X25519MLKEM768"), "{body}");
    }
}
