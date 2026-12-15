use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub auth: AuthConfig,
    pub turn: TurnConfig,
    pub relay: RelayConfig,
    #[serde(default)]
    pub gate: GateConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    pub rate_limit: RateLimitConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsConfig {
    pub enabled: bool,
    pub cert_path: Option<String>,
    pub key_path: Option<String>,
    pub client_ca_path: Option<String>,
    #[serde(default)]
    pub client_crl_path: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig {
                host: "127.0.0.1".to_string(),
                port: 8080,
            },
            database: DatabaseConfig {
                path: "signaling.db".to_string(),
            },
            auth: AuthConfig {
                registration_difficulty: 16,
            },
            turn: TurnConfig {
                secret: std::env::var("SIGNALING_TURN_SECRET").unwrap_or_default(),
                realm: "indidus".to_string(),
            },
            relay: RelayConfig {
                storage_path: "./data/shares".to_string(),
                max_share_size: 10 * 1024 * 1024, // 10MB
                default_ttl: 3600,                // 1 hour
            },
            gate: GateConfig::default(),
            tls: TlsConfig::default(),
            rate_limit: RateLimitConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseConfig {
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthConfig {
    pub registration_difficulty: u32, // number of leading zero bits
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TurnConfig {
    pub secret: String,
    pub realm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayConfig {
    pub storage_path: String,
    pub max_share_size: usize,
    pub default_ttl: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub requests_per_second: u32,
    pub burst_size: u32,
    pub max_concurrent_connections: Option<usize>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_second: 1,
            burst_size: 5,
            max_concurrent_connections: Some(50_000), // Default safe limit for 4GB RAM
        }
    }
}

/// Configuration for native Post-Quantum mTLS (`X25519MLKEM768` + `ML-DSA-87`).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GateConfig {
    /// When true, registration requires a valid `ML-DSA-87` client certificate verified
    /// natively by `tokio-rustls` `WebPkiClientVerifier` during the TLS handshake.
    pub mtls_required: bool,
    /// Shared secret authenticating internal Gate <-> Signaling requests (`/identities/verify-key`, `/devices/verify-active`, `/ca/revoke`).
    /// Loaded from `INDIDUS_INTERNAL_API_SECRET` when unset in config.
    #[serde(default)]
    pub internal_api_secret: Option<String>,
    /// Base URL for `indidus-gate` so `POST /devices/{id}/wipe-ack` can trigger `POST /ca/revoke`.
    #[serde(default)]
    pub gate_url: Option<String>,
    /// Optional PEM path to Gate CA certificate when calling `gate_url` over PQ/private TLS.
    #[serde(default)]
    pub gate_ca_cert_path: Option<String>,
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut cfg = if let Some(p) = path {
            let content = std::fs::read_to_string(p).map_err(|e| Error::Internal(e.to_string()))?;
            toml::from_str(&content).map_err(|e| Error::Internal(e.to_string()))?
        } else {
            Self::default()
        };
        if let Ok(secret) = std::env::var("SIGNALING_TURN_SECRET")
            && !secret.is_empty()
        {
            cfg.turn.secret = secret;
        }
        if let Ok(internal_secret) = std::env::var("INDIDUS_INTERNAL_API_SECRET")
            && !internal_secret.is_empty()
        {
            cfg.gate.internal_api_secret = Some(internal_secret);
        }
        if let Ok(gate_url) = std::env::var("INDIDUS_GATE_URL")
            && !gate_url.is_empty()
        {
            cfg.gate.gate_url = Some(gate_url);
        }
        Ok(cfg)
    }
}
