#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
use common::{TestServer, solve_pow};
use crypto::HybridSigningKey;
use indidus_relay_proto::signaling::RegisterIdentityRequest;
use prost::Message;
use reqwest::{Client, StatusCode};

async fn register_proto(
    client: &Client,
    url: &str,
    username: &str,
    pk_hex: &str,
    pow: u64,
    gate_header: Option<&str>,
) -> reqwest::Response {
    let req = RegisterIdentityRequest {
        username: username.to_string(),
        name: format!("Display {}", username),
        root_public_key: pk_hex.to_string(),
        pow_nonce: pow,
    };
    let mut buf = Vec::new();
    req.encode(&mut buf).unwrap();

    let mut builder = client
        .post(url)
        .header("Content-Type", "application/x-protobuf");
    if let Some(h) = gate_header {
        builder = builder.header("X-Client-Cert-Verified", h);
    }
    builder.body(buf).send().await.unwrap()
}

/// When `gate.mtls_required = false` (default), registration works
/// without the X-Client-Cert-Verified header — PoW only.
#[tokio::test]
async fn test_registration_gate_disabled() {
    let server = TestServer::spawn().await;
    let client = Client::new();
    let username = "gate_off_user";

    let signing_key = HybridSigningKey::generate();
    let public_key_hex = hex::encode(signing_key.verifying_key().as_bytes());

    let pow_nonce = solve_pow(username, server.config.auth.registration_difficulty);

    let resp = register_proto(
        &client,
        &server.url("/register"),
        username,
        &public_key_hex,
        pow_nonce,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
}

/// When `gate.mtls_required = true`, registration WITHOUT real PQ mTLS
/// client authentication (even if spoofed `X-Client-Cert-Verified: true` is sent)
/// MUST be rejected.
#[tokio::test]
async fn test_registration_gate_enabled_no_cert_and_spoofed_header_rejected() {
    let server = TestServer::spawn_with_gate().await;
    let client = Client::new();

    for (idx, spoof_hdr) in [None, Some("true"), Some("True")].into_iter().enumerate() {
        let username = format!("gate_on_rejected_{}", idx);
        let signing_key = HybridSigningKey::generate();
        let public_key_hex = hex::encode(signing_key.verifying_key().as_bytes());
        let pow_nonce = solve_pow(&username, server.config.auth.registration_difficulty);

        let resp = register_proto(
            &client,
            &server.url("/register"),
            &username,
            &public_key_hex,
            pow_nonce,
            spoof_hdr,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
}

/// When `gate.mtls_required = true` and `tls.enabled = true`, native PQ-TLS/mTLS
/// with a real `ML-DSA-87` client certificate succeeds for matching CN and
/// rejects mismatched usernames or unauthenticated TLS clients.
#[tokio::test]
async fn test_registration_pq_mtls_real_cert_and_subject_binding() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let harness = TestServer::spawn_with_pq_mtls("gate_pq_user").await;
    let ca_cert = reqwest::Certificate::from_pem(&harness.ca_cert_pem).unwrap();
    let identity = reqwest::Identity::from_pem(&harness.client_identity_pem).unwrap();

    // 1. Authenticated ML-DSA-87 client over X25519MLKEM768 TLS 1.3 succeeds
    let mtls_client = Client::builder()
        .tls_certs_only(vec![ca_cert.clone()])
        .identity(identity)
        .build()
        .unwrap();

    let sk = HybridSigningKey::generate();
    let pk_hex = hex::encode(sk.verifying_key().as_bytes());
    let pow = solve_pow(
        "gate_pq_user",
        harness.server.config.auth.registration_difficulty,
    );
    let resp = register_proto(
        &mtls_client,
        &harness.server.https_url("/register"),
        "gate_pq_user",
        &pk_hex,
        pow,
        None,
    )
    .await;
    let status = resp.status();
    if status != StatusCode::CREATED {
        let body = resp.text().await.unwrap_or_default();
        panic!("Expected 201 CREATED, got {}: {}", status, body);
    }

    // 2. Subject binding: registering another username with gate_pq_user's cert is rejected
    let sk_other = HybridSigningKey::generate();
    let pk_other_hex = hex::encode(sk_other.verifying_key().as_bytes());
    let pow_other = solve_pow(
        "impersonated_user",
        harness.server.config.auth.registration_difficulty,
    );
    let resp_mismatch = register_proto(
        &mtls_client,
        &harness.server.https_url("/register"),
        "impersonated_user",
        &pk_other_hex,
        pow_other,
        None,
    )
    .await;
    assert_eq!(resp_mismatch.status(), StatusCode::UNAUTHORIZED);

    // 3. Unauthenticated TLS client (no client cert) is rejected at application gate
    let no_cert_client = Client::builder()
        .tls_certs_only(vec![ca_cert])
        .build()
        .unwrap();
    let sk_nocert = HybridSigningKey::generate();
    let pk_nocert_hex = hex::encode(sk_nocert.verifying_key().as_bytes());
    let pow_nocert = solve_pow(
        "anon_tls_user",
        harness.server.config.auth.registration_difficulty,
    );
    let resp_nocert = register_proto(
        &no_cert_client,
        &harness.server.https_url("/register"),
        "anon_tls_user",
        &pk_nocert_hex,
        pow_nocert,
        Some("true"),
    )
    .await;
    assert_eq!(resp_nocert.status(), StatusCode::UNAUTHORIZED);
}

/// When `registration_difficulty = 0`, PoW is skipped entirely.
/// This verifies the optional PoW mechanism for mTLS-gated deployments.
#[tokio::test]
async fn test_registration_pow_disabled() {
    let server = TestServer::spawn_with_no_pow().await;
    let client = Client::new();
    let username = "no_pow_user";

    let signing_key = HybridSigningKey::generate();
    let public_key_hex = hex::encode(signing_key.verifying_key().as_bytes());

    // Send pow_nonce = 0 (wrong nonce) — should still succeed because difficulty = 0
    let resp = register_proto(
        &client,
        &server.url("/register"),
        username,
        &public_key_hex,
        0,
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
}

/// Under native PQ-TLS, `/identities/verify-key` MUST fail closed (401) when
/// `X-Internal-Secret` is missing or invalid.
#[tokio::test]
async fn test_verify_identity_key_requires_internal_secret_under_tls() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let harness = TestServer::spawn_with_pq_mtls("verify_key_user").await;
    let ca_cert = reqwest::Certificate::from_pem(&harness.ca_cert_pem).unwrap();
    let client = Client::builder()
        .tls_certs_only(vec![ca_cert])
        .build()
        .unwrap();

    let sk = HybridSigningKey::generate();
    let pk_hex = hex::encode(sk.verifying_key().as_bytes());
    let resp = client
        .post(harness.server.https_url("/identities/verify-key"))
        .json(&serde_json::json!({
            "username": "verify_key_user",
            "public_key": pk_hex,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
