#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

use indidus_relay_signaling::{Config, server::run_with_listener};
use std::net::SocketAddr;
use tempfile::NamedTempFile;
use tokio::net::TcpListener;

pub struct TestServer {
    pub addr: SocketAddr,
    pub config: Config,
    _temp_db: NamedTempFile,
}

impl TestServer {
    pub async fn spawn() -> Self {
        let temp_db = NamedTempFile::new().unwrap();
        let db_path = temp_db.path().to_str().unwrap().to_string();

        let mut config = Config::default();
        config.server.host = "127.0.0.1".to_string();
        config.server.port = 0; // OS picks free port
        config.database.path = db_path;
        config.auth.registration_difficulty = 10; // High enough to avoid accidental success

        Self::spawn_with_config(config, temp_db).await
    }

    /// Spawn a test server with rate limiting disabled for multi-step functional suites.
    pub async fn spawn_without_rate_limit() -> Self {
        let temp_db = NamedTempFile::new().unwrap();
        let db_path = temp_db.path().to_str().unwrap().to_string();

        let mut config = Config::default();
        config.server.host = "127.0.0.1".to_string();
        config.server.port = 0;
        config.database.path = db_path;
        config.auth.registration_difficulty = 10;
        config.rate_limit.enabled = false;

        Self::spawn_with_config(config, temp_db).await
    }

    /// Spawn a test server with `gate.mtls_required = true`.
    pub async fn spawn_with_gate() -> Self {
        let temp_db = NamedTempFile::new().unwrap();
        let db_path = temp_db.path().to_str().unwrap().to_string();

        let mut config = Config::default();
        config.server.host = "127.0.0.1".to_string();
        config.server.port = 0;
        config.database.path = db_path;
        config.auth.registration_difficulty = 10;
        config.gate.mtls_required = true;

        Self::spawn_with_config(config, temp_db).await
    }

    /// Spawn a test server with `registration_difficulty = 0` (PoW disabled).
    pub async fn spawn_with_no_pow() -> Self {
        let temp_db = NamedTempFile::new().unwrap();
        let db_path = temp_db.path().to_str().unwrap().to_string();

        let mut config = Config::default();
        config.server.host = "127.0.0.1".to_string();
        config.server.port = 0;
        config.database.path = db_path;
        config.auth.registration_difficulty = 0; // PoW disabled

        Self::spawn_with_config(config, temp_db).await
    }

    async fn spawn_with_config(config: Config, temp_db: NamedTempFile) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let config_clone = config.clone();
        tokio::spawn(async move {
            let _ = run_with_listener(config_clone, listener).await;
        });

        // Wait for server to start
        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;

        Self {
            addr,
            config,
            _temp_db: temp_db,
        }
    }

    pub fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{}", self.addr.port(), path)
    }

    pub fn https_url(&self, path: &str) -> String {
        format!("https://127.0.0.1:{}{}", self.addr.port(), path)
    }

    /// Spawn a PQ-TLS/mTLS test server (`X25519MLKEM768` + `ML-DSA-87` CA/client cert).
    pub async fn spawn_with_pq_mtls(client_cn: &str) -> PqMtlsTestHarness {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType,
            ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ML_DSA_87,
        };
        let cert_dir = tempfile::TempDir::new().unwrap();

        // 1. Ephemeral ML-DSA-87 Root CA
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "Indidus Test PQ CA");
        ca_params.distinguished_name = ca_dn;
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_kp = KeyPair::generate_for(&PKCS_ML_DSA_87).unwrap();
        let ca_cert = ca_params.self_signed(&ca_kp).unwrap();
        let ca_cert_pem = ca_cert.pem();
        let issuer = Issuer::from_ca_cert_pem(&ca_cert_pem, &ca_kp).unwrap();

        // 2. Server Certificate (127.0.0.1 / localhost)
        let mut srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        srv_params
            .subject_alt_names
            .push(rcgen::SanType::IpAddress(std::net::IpAddr::V4(
                std::net::Ipv4Addr::LOCALHOST,
            )));
        srv_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let srv_kp = KeyPair::generate_for(&PKCS_ML_DSA_87).unwrap();
        let srv_cert = srv_params.signed_by(&srv_kp, &issuer).unwrap();

        let ca_path = cert_dir.path().join("ca.crt");
        let srv_cert_path = cert_dir.path().join("server.crt");
        let srv_key_path = cert_dir.path().join("server.key");
        std::fs::write(&ca_path, ca_cert_pem.as_bytes()).unwrap();
        std::fs::write(&srv_cert_path, srv_cert.pem().as_bytes()).unwrap();
        std::fs::write(&srv_key_path, srv_kp.serialize_pem().as_bytes()).unwrap();

        // 3. Client Certificate
        let mut cli_params = CertificateParams::new(vec![client_cn.to_string()]).unwrap();
        let mut cli_dn = DistinguishedName::new();
        cli_dn.push(DnType::CommonName, client_cn);
        cli_params.distinguished_name = cli_dn;
        cli_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let cli_kp = KeyPair::generate_for(&PKCS_ML_DSA_87).unwrap();
        let cli_cert = cli_params.signed_by(&cli_kp, &issuer).unwrap();
        let mut client_identity_pem = cli_cert.pem().into_bytes();
        client_identity_pem.extend_from_slice(cli_kp.serialize_pem().as_bytes());

        let temp_db = NamedTempFile::new().unwrap();
        let db_path = temp_db.path().to_str().unwrap().to_string();
        let mut config = Config::default();
        config.server.host = "127.0.0.1".to_string();
        config.server.port = 0;
        config.database.path = db_path;
        config.auth.registration_difficulty = 10;
        config.gate.mtls_required = true;
        config.tls = indidus_relay_signaling::config::TlsConfig {
            enabled: true,
            cert_path: Some(srv_cert_path.to_str().unwrap().to_string()),
            key_path: Some(srv_key_path.to_str().unwrap().to_string()),
            client_ca_path: Some(ca_path.to_str().unwrap().to_string()),
            client_crl_path: None,
        };

        let server = Self::spawn_with_config(config, temp_db).await;
        PqMtlsTestHarness {
            server,
            ca_cert_pem: ca_cert_pem.into_bytes(),
            client_identity_pem,
            _cert_dir: cert_dir,
        }
    }

    pub fn ws_url(&self) -> String {
        format!("ws://127.0.0.1:{}/ws", self.addr.port())
    }
}

pub struct PqMtlsTestHarness {
    pub server: TestServer,
    pub ca_cert_pem: Vec<u8>,
    pub client_identity_pem: Vec<u8>,
    _cert_dir: tempfile::TempDir,
}

pub fn solve_pow(username: &str, difficulty: u32) -> u64 {
    use sha2::{Digest, Sha512};
    let mut nonce: u64 = 0;
    loop {
        let mut hasher = Sha512::new();
        hasher.update(username.as_bytes());
        hasher.update(nonce.to_be_bytes());
        let result: [u8; 64] = hasher.finalize().into();

        if crypto::pow::check_difficulty_512(&result, difficulty) {
            return nonce;
        }
        nonce += 1;
    }
}

pub fn make_register_req(
    username: &str,
    pk_hex: &str,
    pow_nonce: u64,
    device_id: &str,
) -> indidus_relay_proto::signaling::RegisterIdentityRequest {
    let kem_kp = crypto::HybridKemKeypair::generate();
    let kem_pk_hex = hex::encode(kem_kp.public_key().as_bytes());
    indidus_relay_proto::signaling::RegisterIdentityRequest {
        username: username.to_string(),
        name: format!("Display {}", username),
        root_public_key: pk_hex.to_string(),
        pow_nonce,
        device_id: device_id.to_string(),
        device_public_key: pk_hex.to_string(),
        device_name: Some("Test Device".to_string()),
        node_id: None,
        revocation_authority_pk: pk_hex.to_string(),
        recovery_authority_pk: pk_hex.to_string(),
        sss_recovery_pk: None,
        revocation_epoch: 1,
        device_kem_public_key: kem_pk_hex,
        registration_proof: String::new(),
    }
}

pub fn generate_signature(
    private_key_bytes: &[u8],
    method: &str,
    path: &str,
    timestamp: u64,
    body: &[u8],
) -> String {
    let body_hash = hex::encode(crypto::hmac::sha512(body));
    let signed_data = format!("{}|{}|{}|{}", method, path, timestamp, body_hash);

    let signing_key = crypto::HybridSigningKey::from_seed_slice(private_key_bytes)
        .expect("Valid 64-byte HybridSigningKey seed required");
    let signature = signing_key.sign(signed_data.as_bytes());
    hex::encode(signature.as_bytes())
}

pub fn signed_register_request(
    client: &reqwest::Client,
    url: &str,
    signing_key: &crypto::HybridSigningKey,
    req: &indidus_relay_proto::signaling::RegisterIdentityRequest,
) -> reqwest::RequestBuilder {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut owned = req.clone();
    if owned.device_kem_public_key.trim().is_empty() {
        let kem_kp = crypto::HybridKemKeypair::generate();
        owned.device_kem_public_key = hex::encode(kem_kp.public_key().as_bytes());
    }
    if owned.registration_proof.trim().is_empty() {
        let device_pk_hex = if owned.device_public_key.trim().is_empty() {
            owned.root_public_key.trim()
        } else {
            owned.device_public_key.trim()
        };
        let proof_msg = format!(
            "REGISTER_IDENTITY|{}|{}|{}|{}|{}",
            owned.username,
            owned.device_id.trim(),
            device_pk_hex,
            owned.device_kem_public_key.trim(),
            ts
        );
        owned.registration_proof = hex::encode(signing_key.sign(proof_msg.as_bytes()).as_bytes());
    }
    let mut buf = Vec::new();
    prost::Message::encode(&owned, &mut buf).expect("encode RegisterIdentityRequest");
    let sig = generate_signature(&*signing_key.to_seed_bytes(), "POST", "/register", ts, &buf);
    client
        .post(url)
        .header("Content-Type", "application/x-protobuf")
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .body(buf)
}
