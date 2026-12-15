#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
use common::{TestServer, make_register_req, signed_register_request, solve_pow};
use reqwest::{Client, StatusCode};

#[tokio::test]
async fn test_registration_rate_limiting() {
    let server = TestServer::spawn().await;
    let client = Client::new();
    let username = "rate_limit_user";

    // We have a burst size of 5. Let's try 10 requests rapidly.

    let mut success_count = 0;
    let mut throttled_count = 0;
    let signing_key = crypto::HybridSigningKey::generate();
    let public_key_hex = hex::encode(signing_key.verifying_key().as_bytes());

    for i in 0..10 {
        let unique_username = format!("{}_{}", username, i);
        let pow_nonce = solve_pow(&unique_username, server.config.auth.registration_difficulty);

        let req = make_register_req(
            &unique_username,
            &public_key_hex,
            pow_nonce,
            &format!("dev-{unique_username}"),
        );
        let resp = signed_register_request(&client, &server.url("/register"), &signing_key, &req)
            .send()
            .await
            .unwrap();

        match resp.status() {
            StatusCode::CREATED => success_count += 1,
            StatusCode::TOO_MANY_REQUESTS => throttled_count += 1,
            _ => panic!("Unexpected status code: {}", resp.status()),
        }
    }

    println!("Success: {}, Throttled: {}", success_count, throttled_count);

    // Burst is 5, so we expect around 5-6 successes and some throttled
    assert!(success_count >= 5, "Expected at least 5 successes (burst)");
    assert!(
        throttled_count > 0,
        "Expected at least some requests to be throttled"
    );
}
