use crate::{Config, Error, Result, db::Db, viewer};
use dashmap::DashMap;
use tokio::sync::mpsc;

use axum::{
    Router,
    extract::State,
    response::IntoResponse,
    routing::{delete, get, post},
};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use std::net::SocketAddr;
use std::sync::Arc;
use tower_governor::{
    GovernorLayer, governor::GovernorConfigBuilder, key_extractor::PeerIpKeyExtractor,
};
use tower_http::trace::TraceLayer;

#[derive(Clone, Debug)]
pub struct VerifiedClientCertInfo {
    pub common_name: Option<String>,
    pub device_id: Option<String>,
    pub fingerprint_sha512: String,
    pub serial_hex: String,
}

#[derive(Clone, Debug, Default)]
pub struct TlsVerifiedClientCert(pub Option<VerifiedClientCertInfo>);

pub struct AppState {
    pub config: Config,
    pub db: Db,
    pub peers: DashMap<String, mpsc::Sender<crate::signaling::OutboundFrame>>,
    pub pairing_sessions: mini_moka::sync::Cache<String, crate::pairing::PairingCodeSlot>,
    pub pairing_lock: std::sync::Mutex<()>,
    /// Bounded TTL replay cache preventing request & WS_INIT signature replay within the ±60s window.
    pub replay_cache: mini_moka::sync::Cache<String, ()>,
    pub replay_lock: std::sync::Mutex<()>,
    pub http_client: reqwest::Client,
    pub prometheus_handle: PrometheusHandle,
    /// Limits concurrent cryptographic handshakes to prevent CPU saturation (Thundering Herd)
    pub handshake_semaphore: Arc<tokio::sync::Semaphore>,
}

impl AppState {
    /// Records `replay_key` atomically; returns `false` if already seen within the TTL window.
    pub fn record_replay_token(&self, replay_key: &str) -> bool {
        let key = replay_key.to_string();
        let _guard = self.replay_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.replay_cache.contains_key(&key) {
            return false;
        }
        self.replay_cache.insert(key, ());
        true
    }

    pub fn new(config: Config) -> anyhow::Result<Self> {
        let db = Db::open(&config.database.path)?;
        let prometheus_handle = match PrometheusBuilder::new().install_recorder() {
            Ok(h) => h,
            Err(_) => PrometheusBuilder::new().build_recorder().handle(),
        };

        let pairing_sessions = mini_moka::sync::Cache::builder()
            .max_capacity(1000)
            .time_to_live(std::time::Duration::from_secs(300)) // 5 minute TTL
            .build();

        let replay_cache = mini_moka::sync::Cache::builder()
            .max_capacity(100_000)
            .time_to_live(std::time::Duration::from_secs(125)) // > +/-60s drift window
            .build();

        // Limit concurrent handshakes to 100 on 1 core, or 200 per CPU core on larger servers
        let max_concurrent_handshakes = 200; // Hard limit for safety on small instances
        let handshake_semaphore = Arc::new(tokio::sync::Semaphore::new(max_concurrent_handshakes));

        let mut http_builder = reqwest::Client::builder()
            .min_tls_version(reqwest::tls::Version::TLS_1_3)
            .timeout(std::time::Duration::from_secs(10));
        if let Some(ca_path) = &config.gate.gate_ca_cert_path {
            let pem_bytes = std::fs::read(ca_path)
                .map_err(|e| anyhow::anyhow!("Failed to read gate_ca_cert_path: {}", e))?;
            let ca_cert = reqwest::Certificate::from_pem(&pem_bytes)?;
            http_builder = http_builder.tls_certs_only(vec![ca_cert]);
        }
        let http_client = http_builder.build()?;

        Ok(Self {
            config,
            db,
            peers: DashMap::new(),
            pairing_sessions,
            pairing_lock: std::sync::Mutex::new(()),
            replay_cache,
            replay_lock: std::sync::Mutex::new(()),
            http_client,
            prometheus_handle,
            handshake_semaphore,
        })
    }

    pub async fn db_call<F, R>(&self, f: F) -> Result<R>
    where
        F: FnOnce(&Db) -> anyhow::Result<R> + Send + 'static,
        R: Send + 'static,
    {
        let db = self.db.clone();
        tokio::task::spawn_blocking(move || f(&db))
            .await
            .map_err(|e| Error::Internal(format!("DB task error: {}", e)))?
            .map_err(|e| Error::Internal(e.to_string()))
    }
}

pub fn create_app(state: Arc<AppState>) -> Router {
    let mut router = Router::new()
        .route("/health", get(health_check))
        .route(
            "/friends/accept/{username}",
            post(crate::friends::accept_friend_request),
        )
        .route("/friends/{username}", delete(crate::friends::remove_friend))
        .route("/turn", get(crate::turn::get_turn_credentials))
        .route("/audit", get(crate::audit::get_audit_logs))
        .route("/ws", get(crate::signaling::signaling_handler))
        .route("/mailbox", post(crate::mailbox::enqueue_message))
        .route("/mailbox/{device_id}", get(crate::mailbox::get_mailbox))
        .route("/shares", post(crate::relay::upload_share))
        .route(
            "/shares/{id}",
            get(crate::relay::download_share).delete(crate::relay::revoke_share),
        )
        .route(
            "/shares/{id}/acknowledge",
            post(crate::relay::acknowledge_share),
        )
        .route("/v/{id}", get(viewer::serve_viewer))
        .route("/pkg/{*path}", get(viewer::static_handler))
        .route("/metrics", get(metrics_handler));

    let governor_config = if state.config.rate_limit.enabled {
        let cfg = GovernorConfigBuilder::default()
            .key_extractor(PeerIpKeyExtractor)
            .per_second(state.config.rate_limit.requests_per_second as u64)
            .burst_size(state.config.rate_limit.burst_size)
            .finish()
            .map(Arc::new);
        if cfg.is_none() {
            tracing::warn!("Rate limit configuration invalid; skipping rate-limiting layers");
        }
        cfg
    } else {
        None
    };

    if let Some(governor_config) = governor_config {
        router = router
            .route(
                "/identities/verify-key",
                post(crate::auth::verify_identity_key)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/identities/rotate-revocation-key",
                post(crate::auth::rotate_revocation_key)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/identities/sss-key",
                post(crate::auth::register_sss_key)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/register",
                post(crate::auth::register_identity)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/identities/me/name",
                axum::routing::patch(crate::auth::update_identity_name)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/devices",
                post(crate::devices::register_device)
                    .get(crate::devices::list_devices)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/devices/verify-active",
                post(crate::devices::verify_active_device)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/devices/{id}/revoke",
                post(crate::devices::revoke_device)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/devices/{id}/wipe-ack",
                post(crate::devices::wipe_ack).layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/friends",
                post(crate::friends::send_friend_request)
                    .get(crate::friends::list_friends)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/collections/invites",
                post(crate::collections::invite_to_collection)
                    .get(crate::collections::list_collection_invites)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/collections/invites/{id}/accept",
                post(crate::collections::accept_collection_invite)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/collections/{id}/members",
                get(crate::collections::list_collection_members)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/collections/{id}/members/{member_id}",
                delete(crate::collections::remove_collection_member)
                    .patch(crate::collections::update_collection_member_role)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/collections/{id}/snapshot",
                axum::routing::put(crate::collections::put_collection_snapshot)
                    .get(crate::collections::get_collection_snapshot)
                    .delete(crate::collections::delete_collection_snapshot)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/pairing/codes",
                post(crate::pairing::create_pairing_code)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/pairing/codes/resolve",
                post(crate::pairing::resolve_pairing_code)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/pairing/codes/{lookup_id}/confirm",
                post(crate::pairing::submit_pake_confirm)
                    .get(crate::pairing::poll_pake_confirm)
                    .layer(GovernorLayer::new(governor_config.clone())),
            )
            .route(
                "/pairing/codes/{lookup_id}",
                delete(crate::pairing::delete_pairing_code)
                    .layer(GovernorLayer::new(governor_config.clone())),
            );
    } else {
        router = router
            .route(
                "/identities/verify-key",
                post(crate::auth::verify_identity_key),
            )
            .route(
                "/identities/rotate-revocation-key",
                post(crate::auth::rotate_revocation_key),
            )
            .route("/identities/sss-key", post(crate::auth::register_sss_key))
            .route("/register", post(crate::auth::register_identity))
            .route(
                "/identities/me/name",
                axum::routing::patch(crate::auth::update_identity_name),
            )
            .route(
                "/devices",
                post(crate::devices::register_device).get(crate::devices::list_devices),
            )
            .route(
                "/devices/verify-active",
                post(crate::devices::verify_active_device),
            )
            .route("/devices/{id}/revoke", post(crate::devices::revoke_device))
            .route("/devices/{id}/wipe-ack", post(crate::devices::wipe_ack))
            .route(
                "/friends",
                post(crate::friends::send_friend_request).get(crate::friends::list_friends),
            )
            .route(
                "/collections/invites",
                post(crate::collections::invite_to_collection)
                    .get(crate::collections::list_collection_invites),
            )
            .route(
                "/collections/invites/{id}/accept",
                post(crate::collections::accept_collection_invite),
            )
            .route(
                "/collections/{id}/members",
                get(crate::collections::list_collection_members),
            )
            .route(
                "/collections/{id}/members/{member_id}",
                delete(crate::collections::remove_collection_member)
                    .patch(crate::collections::update_collection_member_role),
            )
            .route(
                "/collections/{id}/snapshot",
                axum::routing::put(crate::collections::put_collection_snapshot)
                    .get(crate::collections::get_collection_snapshot)
                    .delete(crate::collections::delete_collection_snapshot),
            )
            .route("/pairing/codes", post(crate::pairing::create_pairing_code))
            .route(
                "/pairing/codes/resolve",
                post(crate::pairing::resolve_pairing_code),
            )
            .route(
                "/pairing/codes/{lookup_id}/confirm",
                post(crate::pairing::submit_pake_confirm).get(crate::pairing::poll_pake_confirm),
            )
            .route(
                "/pairing/codes/{lookup_id}",
                delete(crate::pairing::delete_pairing_code),
            );
    }

    router
        .layer(axum::middleware::from_fn(
            |mut req: axum::extract::Request, next: axum::middleware::Next| async move {
                if req.extensions().get::<TlsVerifiedClientCert>().is_none() {
                    req.extensions_mut()
                        .insert(TlsVerifiedClientCert::default());
                }
                next.run(req).await
            },
        ))
        .layer(TraceLayer::new_for_http())
        .layer(axum::extract::DefaultBodyLimit::max(10 * 1024 * 1024)) // 10MB global limit
        .with_state(state)
}

fn pinned_outbound_crypto_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
    let mut provider = default_provider();
    provider.cipher_suites = vec![
        cipher_suite::TLS13_AES_256_GCM_SHA384,
        cipher_suite::TLS13_AES_128_GCM_SHA256,
        cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    provider
}

pub fn build_tls_acceptor(
    config: &crate::config::TlsConfig,
) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
    let mut base_provider = rustls::crypto::aws_lc_rs::default_provider();
    base_provider.cipher_suites = vec![
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        rustls::crypto::aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    base_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    let provider = Arc::new(base_provider);
    let _ = pinned_outbound_crypto_provider().install_default();

    let cert_path = config
        .cert_path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("tls.cert_path is required when tls.enabled = true"))?;
    let key_path = config
        .key_path
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("tls.key_path is required when tls.enabled = true"))?;

    let mut cert_reader = std::io::BufReader::new(std::fs::File::open(cert_path)?);
    let certs: Vec<rustls_pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader).collect::<std::result::Result<Vec<_>, _>>()?;
    let mut key_reader = std::io::BufReader::new(std::fs::File::open(key_path)?);
    let key = rustls_pemfile::private_key(&mut key_reader)?
        .ok_or_else(|| anyhow::anyhow!("No private key found in {}", key_path))?;

    let client_auth = if let Some(client_ca_path) = &config.client_ca_path {
        let mut ca_reader = std::io::BufReader::new(std::fs::File::open(client_ca_path)?);
        let ca_certs: Vec<rustls_pki_types::CertificateDer<'static>> =
            rustls_pemfile::certs(&mut ca_reader).collect::<std::result::Result<Vec<_>, _>>()?;
        let mut roots = rustls::RootCertStore::empty();
        for cert in ca_certs {
            roots.add(cert)?;
        }
        let mut verifier_builder = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        );
        if let Some(crl_path) = &config.client_crl_path {
            let mut crl_reader = std::io::BufReader::new(std::fs::File::open(crl_path)?);
            let crls: Vec<rustls_pki_types::CertificateRevocationListDer<'static>> =
                rustls_pemfile::crls(&mut crl_reader)
                    .collect::<std::result::Result<Vec<_>, _>>()?;
            if !crls.is_empty() {
                verifier_builder = verifier_builder.with_crls(crls);
            }
        }
        verifier_builder.allow_unauthenticated().build()?
    } else {
        rustls::server::WebPkiClientVerifier::no_client_auth()
    };

    let mut server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(client_auth)
        .with_single_cert(certs, key)?;
    // Signaling exposes HTTP/1.1 WebSocket Upgrade (/ws), so keep ALPN strictly on http/1.1
    server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(server_config)))
}

fn extract_verified_client_cert(conn: &rustls::ServerConnection) -> TlsVerifiedClientCert {
    const ML_DSA_87_OID: &str = "2.16.840.1.101.3.4.3.19";
    let Some(certs) = conn.peer_certificates() else {
        return TlsVerifiedClientCert(None);
    };
    let Some(leaf) = certs.first() else {
        return TlsVerifiedClientCert(None);
    };
    let Ok((_, parsed)) = x509_parser::parse_x509_certificate(leaf.as_ref()) else {
        tracing::warn!("Rejected client certificate that failed X.509 parsing");
        return TlsVerifiedClientCert(None);
    };
    let sig_oid = parsed.signature_algorithm.algorithm.to_id_string();
    let spki_oid = parsed.subject_pki.algorithm.algorithm.to_id_string();
    if sig_oid != ML_DSA_87_OID || spki_oid != ML_DSA_87_OID {
        tracing::warn!(
            sig_oid = %sig_oid,
            spki_oid = %spki_oid,
            "Rejected non-ML-DSA-87 client certificate"
        );
        return TlsVerifiedClientCert(None);
    }
    let fingerprint_sha512 = hex::encode(crypto::hmac::sha512(leaf.as_ref()));
    let common_name = parsed
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(ToString::to_string);
    let device_id = parsed
        .subject()
        .iter_organizational_unit()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(ToString::to_string);
    let serial_hex = hex::encode(parsed.raw_serial());
    TlsVerifiedClientCert(Some(VerifiedClientCertInfo {
        common_name,
        device_id,
        fingerprint_sha512,
        serial_hex,
    }))
}

pub async fn run(config: Config) -> anyhow::Result<()> {
    let addr = format!("{}:{}", config.server.host, config.server.port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    run_with_listener(config, listener).await
}

pub async fn run_with_listener(
    config: Config,
    listener: tokio::net::TcpListener,
) -> anyhow::Result<()> {
    let tls_enabled = config.tls.enabled;
    let tls_cfg = config.tls.clone();
    let state = Arc::new(AppState::new(config)?);
    let app = create_app(Arc::clone(&state));

    // Background maintenance task (WAL checkpointing)
    let maintenance_state = Arc::clone(&state);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
        loop {
            interval.tick().await;
            if let Err(e) = maintenance_state.db_call(|db| db.checkpoint()).await {
                tracing::error!("Database maintenance error: {}", e);
            }
        }
    });

    if tls_enabled {
        let acceptor = build_tls_acceptor(&tls_cfg)?;
        tracing::info!(
            "Starting PQ-TLS/mTLS server (X25519MLKEM768 + ML-DSA-87) on {}",
            listener.local_addr()?
        );
        loop {
            let (tcp_stream, remote_addr) = match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    tracing::warn!("Signaling TLS listener accept error: {}", e);
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };
            let acceptor = acceptor.clone();
            let app_clone = app.clone();
            tokio::spawn(async move {
                let tls_stream = match tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    acceptor.accept(tcp_stream),
                )
                .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(e)) => {
                        tracing::debug!("Signaling TLS handshake failed: {}", e);
                        return;
                    }
                    Err(_) => {
                        tracing::debug!("Signaling TLS handshake timed out");
                        return;
                    }
                };
                let client_cert = {
                    let (_, server_conn) = tls_stream.get_ref();
                    extract_verified_client_cert(server_conn)
                };
                let conn_app = app_clone
                    .layer(axum::Extension(client_cert))
                    .layer(axum::Extension(axum::extract::ConnectInfo(remote_addr)));
                let service = hyper_util::service::TowerToHyperService::new(conn_app);
                let builder = hyper_util::server::conn::auto::Builder::new(
                    hyper_util::rt::TokioExecutor::new(),
                );
                if let Err(e) = builder
                    .serve_connection_with_upgrades(
                        hyper_util::rt::TokioIo::new(tls_stream),
                        service,
                    )
                    .await
                {
                    tracing::debug!("Signaling HTTPS connection ended: {}", e);
                }
            });
        }
    } else {
        tracing::info!(
            "Starting server on {} (TLS disabled)",
            listener.local_addr()?
        );
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await?;
    }

    Ok(())
}

async fn health_check() -> &'static str {
    "OK"
}

async fn metrics_handler(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    state.prometheus_handle.render()
}
