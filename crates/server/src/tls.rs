//! TLS fuer ausgehende Verbindungen (Vaultwarden-Proxy, Update-Pruefung).
//!
//! rustls nutzt hier aws-lc-rs statt ring. Damit wird als erstes der hybride
//! Post-Quanten-Schluesselaustausch **X25519MLKEM768** (X25519 + ML-KEM-768, FIPS 203)
//! angeboten: Mitgeschnittener Verkehr bleibt auch gegen spaetere Quantencomputer geschuetzt
//! ("harvest now, decrypt later"). Server ohne ML-KEM bekommen weiterhin X25519.

/// Installiert aws-lc-rs als Standard-Kryptoanbieter von rustls (einmal pro Prozess).
/// Muss vor dem ersten `reqwest::Client::builder().build()` laufen.
pub fn install_pq_provider() {
    // Fehler heisst nur: schon installiert (z. B. mehrfacher Aufruf in Tests).
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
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
