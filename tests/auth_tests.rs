#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
use common::{
    TestServer, generate_signature, make_register_req, signed_register_request, solve_pow,
};
use crypto::HybridSigningKey;
use reqwest::{Client, StatusCode};
use std::time::{SystemTime, UNIX_EPOCH};

#[tokio::test]
async fn test_registration_and_device_management() {
    let server = TestServer::spawn().await;
    let client = Client::new();
    let username = "alice";

    // 1. Generate Key
    let signing_key = HybridSigningKey::generate();
    let public_key = signing_key.verifying_key();
    let public_key_hex = hex::encode(public_key.as_bytes());

    // 2. Solve PoW
    let pow_nonce = solve_pow(username, server.config.auth.registration_difficulty);

    // 3. Register
    let device_id = format!("dev-{username}");
    let req = make_register_req(username, &public_key_hex, pow_nonce, &device_id);
    let resp = signed_register_request(&client, &server.url("/register"), &signing_key, &req)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::CREATED);

    // 4. Test authenticated request (Get Device)
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signature = generate_signature(
        &*signing_key.to_seed_bytes(),
        "GET",
        "/devices",
        timestamp,
        &[],
    );

    let resp = client
        .get(server.url("/devices"))
        .header("X-Device-Id", &device_id)
        .header("X-Timestamp", timestamp.to_string())
        .header("X-Signature", signature)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_bad_pow_rejection() {
    let server = TestServer::spawn().await;
    let client = Client::new();

    let signing_key = HybridSigningKey::generate();
    let public_key_hex = hex::encode(signing_key.verifying_key().as_bytes());

    let req = make_register_req("bot", &public_key_hex, 0, "dev-bot");
    let resp = signed_register_request(&client, &server.url("/register"), &signing_key, &req)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
}
