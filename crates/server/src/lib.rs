//! nrzPass-Server: liefert den Web-Tresor aus und sprich die Bitwarden-API (wie Vaultwarden).
//! Der Server sieht nie ein Master-Passwort und nie Klartext: alle Eintraege kommen fertig
//! verschluesselt vom Client. Die Tresordaten liegen pro Benutzer in einer echten
//! KeePass-KDBX-4-Datei (`vaults/<id>.kdbx`), die zusaetzlich mit einem aus dem Master-Passwort-
//! Login-Secret abgeleiteten Argon2id-Schluessel geschuetzt ist. Es gibt keine SQL-Datenbank mehr.

pub mod account;
pub mod auth;
pub mod ciphers;
pub mod config;
pub mod diag;
pub mod error;
pub mod identity;
pub mod keys;
pub mod legacy;
pub mod mobile;
pub mod nrz;
pub mod ratelimit;
pub mod store;
pub mod tls;
pub mod util;
pub mod vaultfile;
pub mod web;

use axum::extract::DefaultBodyLimit;
use axum::routing::{delete, get, post, put};
use axum::Router;
use error::{ApiError, ApiResult};
use std::sync::Arc;
use store::UserData;
use vaultfile::VaultData;
use zeroize::Zeroizing;

pub use config::Config;

/// Gemeinsamer Zustand aller Anfragen.
pub struct AppState {
    pub cfg: Config,
    pub store: store::Store,
    pub keys: keys::ServerKeys,
    pub ip_limit: ratelimit::RateLimiter,
    pub proxy_limit: ratelimit::RateLimiter,
    pub web: web::WebAssets,
    pub http: reqwest::Client,
    /// Argon2-Hash eines Zufallswerts: gleicht die Antwortzeit bei unbekannten E-Mails an.
    pub dummy_hash: String,
    /// Letzte Anfragen/Anmeldeschritte fuer die Ferndiagnose ueber `/api/nrz/info`.
    pub diag: diag::Diag,
    /// Zertifikat der lokalen CA (PEM) und als DER, falls der HTTPS-Port aktiv ist.
    pub tls_ca_pem: Option<String>,
    pub tls_ca_der: Option<Vec<u8>>,
    /// HTTPS-Port und DNS-Namen (fuer `/api/nrz/info`).
    pub tls_port: Option<u16>,
    pub tls_names: Vec<String>,
}

pub type St = Arc<AppState>;

impl AppState {
    /// Oeffnet den KDBX-Tresor eines Benutzers (Aufrufer haelt `store.vault_gate()`).
    pub async fn open_vault(&self, u: &UserData) -> ApiResult<(Zeroizing<[u8; 32]>, VaultData)> {
        let sealed = u.kdbx_key.as_deref().ok_or_else(|| ApiError::internal("Tresor-Schluessel fehlt"))?;
        let key = vaultfile::open_key(&self.keys, sealed, &u.id).ok_or_else(|| ApiError::internal("Tresor-Schluessel nicht lesbar"))?;
        let path = self.store.vault_path(&u.id);
        let data = if path.exists() { vaultfile::load(&path, &key).map_err(ApiError::internal)? } else { VaultData::default() };
        Ok((key, data))
    }

    pub async fn write_vault(&self, u: &UserData, key: &[u8; 32], data: &VaultData) -> ApiResult<()> {
        vaultfile::save(&self.store.vault_path(&u.id), key, data).map_err(ApiError::internal)
    }
}

/// Oeffnet den Dateispeicher, uebernimmt ggf. die alte Turso-Datenbank und baut den Router.
pub async fn build(cfg: Config) -> anyhow_like::Result<Router> {
    std::fs::create_dir_all(&cfg.data_dir).map_err(|e| format!("DATA_DIR {:?}: {e}", cfg.data_dir))?;
    let keys = keys::ServerKeys::load(&cfg)?;
    let store = store::Store::load(&cfg.data_dir)?;
    let migrated = legacy::migrate(&cfg.data_dir, &store, &keys).await?;
    let _ = migrated;
    restrict_permissions(&cfg.data_dir);
    let web = web::WebAssets::load(cfg.web_dir.clone());
    tls::install_pq_provider();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(20))
        .user_agent(concat!("nrzPass/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| e.to_string())?;
    let dummy_hash = auth::hash_password("nrzpass-dummy-value")?;

    // Optionaler HTTPS-Eingang (fuer Bitwarden-Apps auf iOS/Android, die HTTPS verlangen).
    let mut tls_acceptor = None;
    let mut tls_ca_pem = None;
    let mut tls_ca_der = None;
    if cfg.tls_port != 0 {
        match tls::setup(&cfg.tls_names, &cfg.data_dir) {
            Ok(t) => {
                tls_acceptor = Some(t.acceptor);
                tls_ca_pem = Some(t.ca_pem);
                tls_ca_der = Some(t.ca_der);
            }
            Err(e) => eprintln!("nrzPass: HTTPS nicht eingerichtet: {e}"),
        }
    }
    let tls_port = if tls_acceptor.is_some() { Some(cfg.tls_port) } else { None };
    let tls_names = cfg.tls_names.clone();
    let bind_addr = cfg.address.clone();

    let state = Arc::new(AppState {
        ip_limit: ratelimit::RateLimiter::new(cfg.identity_rate_per_min, cfg.identity_rate_per_min as f64 / 60.0),
        proxy_limit: ratelimit::RateLimiter::new(120, 2.0),
        cfg,
        store,
        keys,
        web,
        http,
        dummy_hash,
        diag: diag::Diag::new(),
        tls_ca_pem,
        tls_ca_der,
        tls_port,
        tls_names,
    });
    let app = router(state);
    if let (Some(acceptor), Some(port)) = (tls_acceptor, tls_port) {
        let addr = format!("{bind_addr}:{port}");
        match tokio::net::TcpListener::bind(&addr).await {
            Ok(inner) => {
                let listener = tls::TlsListener { inner, acceptor };
                let app = app.clone();
                eprintln!("nrzPass: HTTPS auf https://{addr} (CA unter /nrzpass-ca.crt)");
                tokio::spawn(async move {
                    if let Err(e) = axum::serve(listener, app.into_make_service_with_connect_info::<tls::PeerAddr>()).await {
                        eprintln!("nrzPass: HTTPS-Server beendet: {e}");
                    }
                });
            }
            Err(e) => eprintln!("nrzPass: HTTPS-Port {addr} nicht verfuegbar: {e}"),
        }
    }
    Ok(app)
}

pub fn router(state: St) -> Router {
    let api = Router::new()
        .route("/alive", get(util::alive))
        .route("/api/alive", get(util::alive))
        .route("/api/version", get(util::version))
        .route("/api/config", get(util::bw_config))
        // Identity
        .route("/nrzpass-ca.crt", get(nrz::ca_crt))
        .route("/nrzpass.mobileconfig", get(nrz::ca_mobileconfig))
        .route("/api/nrz/ca.crt", get(nrz::ca_crt))
        .route("/api/nrz/ca.mobileconfig", get(nrz::ca_mobileconfig))
        .route("/identity/accounts/prelogin", post(identity::prelogin))
        .route("/identity/accounts/prelogin/password", post(identity::prelogin))
        .route("/api/accounts/prelogin", post(identity::prelogin))
        .route("/api/accounts/prelogin/password", post(identity::prelogin))
        .route("/identity/accounts/register", post(identity::register))
        .route("/api/accounts/register", post(identity::register))
        .route("/identity/connect/token", post(identity::token))
        // Konto
        .route("/api/sync", get(account::sync))
        .route("/api/accounts/profile", get(account::profile).put(account::update_profile).post(account::update_profile))
        .route("/api/accounts/revision-date", get(account::revision_date))
        .route("/api/accounts/password", post(account::change_password))
        .route("/api/accounts/verify-password", post(account::verify_password))
        .route("/api/accounts/delete", post(account::delete_account))
        .route("/api/accounts", delete(account::delete_account))
        .route("/api/accounts/password-hint", post(mobile::password_hint))
        // Geraete / Bitwarden-Client-Kompatibilitaet
        .route("/api/devices/knowndevice", get(util::knowndevice))
        .route("/api/devices", get(mobile::devices))
        .route("/api/devices/identifier/{id}", get(mobile::device_by_identifier))
        .route("/api/devices/identifier/{id}/token", put(mobile::push_ok).post(mobile::push_ok))
        .route("/api/devices/identifier/{id}/clear-token", put(mobile::push_ok).post(mobile::push_ok))
        .route("/api/devices/identifier/{id}/web-push-auth", put(mobile::push_ok).post(mobile::push_ok))
        .route("/api/auth-requests", get(mobile::empty_authed_list))
        .route("/api/auth-requests/pending", get(mobile::empty_authed_list))
        .route("/api/emergency-access/trusted", get(mobile::empty_authed_list))
        .route("/api/emergency-access/granted", get(mobile::empty_authed_list))
        .route("/api/settings/domains", get(util::domains))
        .route("/api/collections", get(util::empty_list))
        .route("/api/organizations", get(util::empty_list))
        .route("/api/sends", get(util::empty_list))
        .route("/api/policies", get(util::empty_list))
        // Zwei-Faktor
        .route("/api/two-factor", get(account::two_factor_list))
        .route("/api/two-factor/get-authenticator", post(account::get_authenticator))
        .route("/api/two-factor/authenticator", put(account::enable_authenticator).post(account::enable_authenticator))
        .route("/api/two-factor/disable", put(account::disable_two_factor).post(account::disable_two_factor))
        // Eintraege und Ordner
        .route("/api/ciphers", get(ciphers::list).post(ciphers::create))
        .route("/api/ciphers/create", post(ciphers::create_with_collections))
        .route(
            "/api/ciphers/import",
            post(ciphers::import).layer(DefaultBodyLimit::max(20 * 1024 * 1024)),
        )
        .route("/api/ciphers/{id}", get(ciphers::get_one).put(ciphers::update).post(ciphers::update).delete(ciphers::hard_delete))
        .route("/api/ciphers/{id}/details", get(ciphers::get_one))
        .route("/api/ciphers/{id}/partial", put(ciphers::partial).post(ciphers::partial))
        .route("/api/ciphers/{id}/delete", put(ciphers::soft_delete).post(ciphers::soft_delete))
        .route("/api/ciphers/{id}/restore", put(ciphers::restore).post(ciphers::restore))
        .route("/api/folders", get(ciphers::list_folders).post(ciphers::create_folder))
        .route("/api/folders/{id}", put(ciphers::update_folder).post(ciphers::update_folder).delete(ciphers::delete_folder))
        // nrzPass-Erweiterungen
        .route("/api/nrz/info", get(nrz::info))
        .route("/api/nrz/linked", get(nrz::list_linked).post(nrz::create_linked))
        .route("/api/nrz/linked/{id}", put(nrz::update_linked).delete(nrz::delete_linked))
        .route("/api/nrz/events", get(nrz::events))
        .route("/api/nrz/devices", get(nrz::devices))
        .route("/api/nrz/devices/{id}", delete(nrz::revoke_device))
        .route("/api/nrz/proxy", post(nrz::proxy))
        .route("/api/nrz/downloads", get(nrz::list_downloads))
        .layer(web::cors_layer());

    Router::new()
        .merge(api)
        .route("/downloads/{file}", get(nrz::download))
        .fallback(web::static_handler)
        .layer(DefaultBodyLimit::max(1024 * 1024))
        .layer(axum::middleware::from_fn_with_state(state.clone(), web::security_headers))
        .layer(axum::middleware::from_fn_with_state(state.clone(), web::request_log))
        .with_state(state)
}

/// Datenbank-/Tresordateien nur fuer den eigenen Benutzer lesbar machen.
fn restrict_permissions(dir: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        for sub in ["accounts", "vaults", "legacy"] {
            let d = dir.join(sub);
            let _ = std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700));
            if let Ok(rd) = std::fs::read_dir(&d) {
                for e in rd.flatten() {
                    let _ = std::fs::set_permissions(e.path(), std::fs::Permissions::from_mode(0o600));
                }
            }
        }
        for f in ["nrzpass.db", "db.key"] {
            let _ = std::fs::set_permissions(dir.join(f), std::fs::Permissions::from_mode(0o600));
        }
    }
}

/// Kleiner Fehlertyp fuer den Start (Meldung als Text).
pub mod anyhow_like {
    pub type Result<T> = std::result::Result<T, String>;
}
