#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
use common::{
    TestServer, generate_signature, make_register_req, signed_register_request, solve_pow,
};
use crypto::HybridSigningKey;
use indidus_relay_proto::relay::UploadResponse;
use indidus_relay_proto::signaling::ErrorResponse;
use prost::Message;
use reqwest::{Client, StatusCode};
use std::time::{SystemTime, UNIX_EPOCH};

#[tokio::test]
async fn test_invalid_pow_rejection() {
    let server = TestServer::spawn().await;
    let client = Client::new();
    let username = "bad_pow_user";

    // 1. Generate Key
    let signing_key = HybridSigningKey::generate();
    let public_key_hex = hex::encode(signing_key.verifying_key().as_bytes());

    // Send a wrong nonce (0 is unlikely to work for difficulty 2)
    let req = make_register_req(username, &public_key_hex, 0, "dev-bad-pow");
    let resp = signed_register_request(&client, &server.url("/register"), &signing_key, &req)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let bytes = resp.bytes().await.unwrap();
    let err = ErrorResponse::decode(bytes).unwrap();
    assert!(err.message.contains("Insufficient Proof-of-Work"));
}

#[tokio::test]
async fn test_expired_share_retrieval() {
    let server = TestServer::spawn().await;
    let client = Client::new();

    // 1. Register to get identity
    let username = "alice";
    let signing_key = HybridSigningKey::generate();
    let public_key_hex = hex::encode(signing_key.verifying_key().as_bytes());

    let pow_nonce = solve_pow(username, server.config.auth.registration_difficulty);

    let device_id = format!("dev-{username}");
    let req = make_register_req(username, &public_key_hex, pow_nonce, &device_id);
    let resp = signed_register_request(&client, &server.url("/register"), &signing_key, &req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 2. Upload share with 1 second TTL
    let payload = b"test_payload";
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signature = generate_signature(
        &*signing_key.to_seed_bytes(),
        "POST",
        "/shares",
        timestamp,
        payload,
    );

    let resp = client
        .post(server.url("/shares"))
        .header("X-Device-Id", &device_id)
        .header("X-Timestamp", timestamp.to_string())
        .header("X-Signature", signature)
        .header("X-Share-TTL", "1")
        .body(payload.to_vec())
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::CREATED);
    let bytes = resp.bytes().await.unwrap();
    let upload_res = UploadResponse::decode(bytes).unwrap();
    let share_id = upload_res.id;

    // 3. Wait for expiration
    tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;

    // 4. Attempt retrieval
    let resp = client
        .get(server.url(&format!("/shares/{}", share_id)))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn test_unauthorized_access() {
    let server = TestServer::spawn().await;
    let client = Client::new();

    // Attempt to access a protected route without authentication headers
    let resp = client.get(server.url("/devices")).send().await.unwrap();

    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
