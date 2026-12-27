#![allow(clippy::unwrap_used, clippy::expect_used)]

use criterion::{Criterion, criterion_group, criterion_main};
use crypto::HybridSigningKey;
use indidus_relay_proto::signaling::RegisterIdentityRequest;
use indidus_relay_signaling::{Config, server::AppState};
use prost::Message;
use reqwest::Client;
use sha2::{Digest, Sha512};
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;
use tokio::net::TcpListener;
use tokio::runtime::Runtime;

pub struct TestServer {
    pub url: String,
    pub config: Config,
    _temp_db: NamedTempFile,
    pub runtime: Runtime,
}

impl TestServer {
    pub fn setup() -> Self {
        let rt = Runtime::new().unwrap();
        let temp_db = NamedTempFile::new().unwrap();
        let db_path = temp_db.path().to_str().unwrap().to_string();

        let mut config = Config::default();
        config.server.host = "127.0.0.1".to_string();
        config.server.port = 0;
        config.database.path = db_path;
        config.auth.registration_difficulty = 8; // Low for endpoint bench
        config.gate.mtls_required = false;
        config.rate_limit.enabled = false;

        let listener = rt.block_on(async { TcpListener::bind("127.0.0.1:0").await.unwrap() });
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{}", addr);

        let config_clone = config.clone();
        rt.spawn(async move {
            let state = Arc::new(AppState::new(config_clone).unwrap());
            let app = indidus_relay_signaling::server::create_app(state);
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });

        Self {
            url,
            config,
            _temp_db: temp_db,
            runtime: rt,
        }
    }
}

fn solve_pow(username: &str, difficulty: u32) -> u64 {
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

fn generate_signature(
    signing_key: &HybridSigningKey,
    method: &str,
    path: &str,
    timestamp: &str,
    body: &[u8],
) -> String {
    let body_hash = hex::encode(crypto::hmac::sha512(body));
    let signed_data = format!("{}|{}|{}|{}", method, path, timestamp, body_hash);
    let signature = signing_key.sign(signed_data.as_bytes());
    hex::encode(signature.as_bytes())
}

static BENCH_COUNTER: AtomicU64 = AtomicU64::new(0);

fn bench_signaling_endpoints(c: &mut Criterion) {
    let server = TestServer::setup();
    let client = Client::new();

    // 1. /register
    c.bench_function("endpoint_signaling_register", |b| {
        b.to_async(&server.runtime).iter(|| async {
            let username = format!("user_{}", BENCH_COUNTER.fetch_add(1, Ordering::Relaxed));
            let signing_key = HybridSigningKey::generate();
            let pk_hex = hex::encode(signing_key.verifying_key().as_bytes());

            let pow_nonce = solve_pow(&username, server.config.auth.registration_difficulty);

            let kem_kp = crypto::HybridKemKeypair::generate();
            let kem_pk_hex = hex::encode(kem_kp.public_key().as_bytes());
            let reg_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .to_string();
            let dev_id = format!("dev-{username}");
            let proof_msg = format!(
                "REGISTER_IDENTITY|{username}|{dev_id}|{pk_hex}|{kem_pk_hex}|{reg_ts}"
            );
            let reg_proof = hex::encode(signing_key.sign(proof_msg.as_bytes()).as_bytes());
            let req = RegisterIdentityRequest {
                username: username.clone(),
                name: format!("Bench {}", username),
                root_public_key: pk_hex.clone(),
                pow_nonce,
                device_id: dev_id,
                device_public_key: pk_hex.clone(),
                device_name: Some("Bench Device".to_string()),
                node_id: None,
                revocation_authority_pk: pk_hex.clone(),
                recovery_authority_pk: pk_hex,
                sss_recovery_pk: None,
                revocation_epoch: 1,
                device_kem_public_key: kem_pk_hex,
                registration_proof: reg_proof,
            };
            let mut buf = Vec::new();
            req.encode(&mut buf).unwrap();
            let reg_hash = hex::encode(crypto::hmac::sha512(&buf));
            let reg_sig_msg = format!("POST|/register|{reg_ts}|{reg_hash}");
            let reg_sig = hex::encode(signing_key.sign(reg_sig_msg.as_bytes()).as_bytes());

            let resp = client
                .post(format!("{}/register", server.url))
                .header("Content-Type", "application/x-protobuf")
                .header("X-Timestamp", reg_ts)
                .header("X-Signature", reg_sig)
                .body(buf)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 201);
            black_box(resp);
        });
    });

    // 2. /devices (list)
    let (fixed_username, fixed_signing_key) = server.runtime.block_on(async {
        let username = "fixed_user";
        let sk = HybridSigningKey::generate();
        let pk_hex = hex::encode(sk.verifying_key().as_bytes());
        let pow = solve_pow(username, server.config.auth.registration_difficulty);

        let kem_kp = crypto::HybridKemKeypair::generate();
        let kem_pk_hex = hex::encode(kem_kp.public_key().as_bytes());
        let reg_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string();
        let dev_id = format!("dev-{username}");
        let proof_msg = format!(
            "REGISTER_IDENTITY|{username}|{dev_id}|{pk_hex}|{kem_pk_hex}|{reg_ts}"
        );
        let reg_proof = hex::encode(sk.sign(proof_msg.as_bytes()).as_bytes());
        let req = RegisterIdentityRequest {
            username: username.to_string(),
            name: format!("Bench {}", username),
            root_public_key: pk_hex.clone(),
            pow_nonce: pow,
            device_id: dev_id,
            device_public_key: pk_hex.clone(),
            device_name: Some("Bench Device".to_string()),
            node_id: None,
            revocation_authority_pk: pk_hex.clone(),
            recovery_authority_pk: pk_hex,
            sss_recovery_pk: None,
            revocation_epoch: 1,
            device_kem_public_key: kem_pk_hex,
            registration_proof: reg_proof,
        };
        let mut buf = Vec::new();
        req.encode(&mut buf).unwrap();
        let reg_hash = hex::encode(crypto::hmac::sha512(&buf));
        let reg_sig_msg = format!("POST|/register|{reg_ts}|{reg_hash}");
        let reg_sig = hex::encode(sk.sign(reg_sig_msg.as_bytes()).as_bytes());

        client
            .post(format!("{}/register", server.url))
            .header("Content-Type", "application/x-protobuf")
            .header("X-Timestamp", reg_ts)
            .header("X-Signature", reg_sig)
            .body(buf)
            .send()
            .await
            .unwrap();
        (username.to_string(), sk)
    });
    let _fixed_pk_hex = hex::encode(fixed_signing_key.verifying_key().as_bytes());

    c.bench_function("endpoint_signaling_list_devices", |b| {
        b.to_async(&server.runtime).iter(|| async {
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                .to_string();
            let signature =
                generate_signature(&fixed_signing_key, "GET", "/devices", &timestamp, &[]);
            let resp = client
                .get(format!("{}/devices", server.url))
                .header("X-Device-Id", format!("dev-{fixed_username}"))
                .header("X-Timestamp", &timestamp)
                .header("X-Signature", &signature)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
            black_box(resp);
        });
    });
}

fn bench_endpoints(c: &mut Criterion) {
    bench_signaling_endpoints(c);
}

criterion_group! {
    name = benches;
    config = Criterion::default().sample_size(10);
    targets = bench_endpoints
}
criterion_main!(benches);
