#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
use common::{TestServer, generate_signature, solve_pow};
use crypto::HybridSigningKey;
use futures::{SinkExt, StreamExt};
use indidus_relay_proto::signaling::{
    DeviceListResponse, Init, RegisterIdentityRequest, RegisterIdentityResponse, SignalingMessage,
    signaling_message::Content,
};
use prost::Message as _;
use reqwest::{Client, StatusCode};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_tungstenite::{connect_async, tungstenite::protocol::Message};

#[tokio::test]
async fn test_mailbox_and_signaling() {
    let server = TestServer::spawn().await;
    let client = Client::new();

    // 1. Setup Alice
    let alice_key = HybridSigningKey::generate();
    let alice_pk_hex = hex::encode(alice_key.verifying_key().as_bytes());
    let alice_pow = solve_pow("alice", server.config.auth.registration_difficulty);

    let mut alice_reg_buf = Vec::new();
    RegisterIdentityRequest {
        username: "alice".to_string(),
        name: "Alice".to_string(),
        root_public_key: alice_pk_hex.clone(),
        pow_nonce: alice_pow,
    }
    .encode(&mut alice_reg_buf)
    .unwrap();

    let resp = client
        .post(server.url("/register"))
        .header("Content-Type", "application/x-protobuf")
        .body(alice_reg_buf)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 2. Setup Bob
    let bob_key = HybridSigningKey::generate();
    let bob_pk_hex = hex::encode(bob_key.verifying_key().as_bytes());
    let bob_pow = solve_pow("bob", server.config.auth.registration_difficulty);

    let mut bob_reg_buf = Vec::new();
    RegisterIdentityRequest {
        username: "bob".to_string(),
        name: "Bob".to_string(),
        root_public_key: bob_pk_hex.clone(),
        pow_nonce: bob_pow,
    }
    .encode(&mut bob_reg_buf)
    .unwrap();

    let resp = client
        .post(server.url("/register"))
        .header("Content-Type", "application/x-protobuf")
        .body(bob_reg_buf)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    let bytes = resp.bytes().await.unwrap();
    let bob_reg_res = RegisterIdentityResponse::decode(bytes).unwrap();
    let bob_identity_id = bob_reg_res.id;

    // Fetch device ID for Bob
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let signature =
        generate_signature(&*bob_key.to_seed_bytes(), "GET", "/devices", timestamp, &[]);
    let resp = client
        .get(server.url("/devices"))
        .header("X-Identity", "bob")
        .header("X-Public-Key", &bob_pk_hex)
        .header("X-Timestamp", timestamp.to_string())
        .header("X-Signature", signature)
        .header("Accept", "application/x-protobuf")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let bytes = resp.bytes().await.unwrap();
    let bob_devices = DeviceListResponse::decode(bytes).unwrap();
    let bob_device_id = bob_devices.devices[0].id.clone();

    // 3. Bob connects via WebSocket
    let (mut ws_stream, _) = connect_async(server.ws_url()).await.unwrap();

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let msg_to_sign = format!(
        "WS_INIT:{}:{}:{}",
        bob_device_id, bob_identity_id, timestamp
    );
    let signature = bob_key.sign(msg_to_sign.as_bytes());
    let sig_hex = hex::encode(signature.as_bytes());

    let init_msg = SignalingMessage {
        content: Some(Content::Init(Init {
            identity_id: bob_identity_id.clone(),
            device_id: bob_device_id.clone(),
            timestamp,
            signature: sig_hex,
        })),
    };
    let mut buf = Vec::new();
    init_msg.encode(&mut buf).unwrap();

    ws_stream.send(Message::Binary(buf.into())).await.unwrap();

    // Bob should get the init success
    let msg = tokio::time::timeout(tokio::time::Duration::from_secs(5), ws_stream.next())
        .await
        .expect("Timeout waiting for WS message")
        .expect("Stream closed")
        .expect("WS error");

    match msg {
        Message::Binary(bin) => {
            let res = SignalingMessage::decode(&bin[..]).unwrap();
            match res.content {
                Some(Content::InitSuccess(_)) => {}
                _ => panic!("Expected InitSuccess, got {:?}", res.content),
            }
        }
        _ => panic!("Expected Binary message, got {:?}", msg),
    }

    // 4. Stale (>60s) WS_INIT timestamp and replayed WS_INIT signature must both be rejected
    let stale_ts = timestamp.saturating_sub(120);
    let id_hash_hex = hex::encode(crypto::hmac::sha512(bob_identity_id.as_bytes()));
    let ffi_msg_stale = format!("WS_INIT|{}|{}|{}", bob_device_id, stale_ts, id_hash_hex);
    let stale_sig = hex::encode(bob_key.sign(ffi_msg_stale.as_bytes()).as_bytes());
    let (mut ws_stale, _) = connect_async(server.ws_url()).await.unwrap();
    let mut stale_buf = Vec::new();
    SignalingMessage {
        content: Some(Content::Init(Init {
            identity_id: bob_identity_id.clone(),
            device_id: bob_device_id.clone(),
            timestamp: stale_ts,
            signature: stale_sig,
        })),
    }
    .encode(&mut stale_buf)
    .unwrap();
    ws_stale
        .send(Message::Binary(stale_buf.into()))
        .await
        .unwrap();
    let stale_resp = tokio::time::timeout(tokio::time::Duration::from_secs(5), ws_stale.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    if let Message::Binary(bin) = stale_resp {
        let res = SignalingMessage::decode(&bin[..]).unwrap();
        assert!(matches!(res.content, Some(Content::ErrorMessage(_))));
    } else {
        panic!("Expected ErrorMessage for stale WS_INIT");
    }

    // FFI canonical format WS_INIT|{device_id}|{ts}|{sha512(identity_id)} succeeds once and fails replay
    let ffi_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let ffi_msg = format!("WS_INIT|{}|{}|{}", bob_device_id, ffi_ts, id_hash_hex);
    let ffi_sig = hex::encode(bob_key.sign(ffi_msg.as_bytes()).as_bytes());
    let mut ffi_buf = Vec::new();
    SignalingMessage {
        content: Some(Content::Init(Init {
            identity_id: bob_identity_id.clone(),
            device_id: bob_device_id.clone(),
            timestamp: ffi_ts,
            signature: ffi_sig,
        })),
    }
    .encode(&mut ffi_buf)
    .unwrap();

    let (mut ws_ffi, _) = connect_async(server.ws_url()).await.unwrap();
    ws_ffi
        .send(Message::Binary(ffi_buf.clone().into()))
        .await
        .unwrap();
    let ok_msg = tokio::time::timeout(tokio::time::Duration::from_secs(5), ws_ffi.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    if let Message::Binary(bin) = ok_msg {
        let res = SignalingMessage::decode(&bin[..]).unwrap();
        assert!(matches!(res.content, Some(Content::InitSuccess(_))));
    }

    let (mut ws_replay, _) = connect_async(server.ws_url()).await.unwrap();
    ws_replay
        .send(Message::Binary(ffi_buf.into()))
        .await
        .unwrap();
    let replay_msg = tokio::time::timeout(tokio::time::Duration::from_secs(5), ws_replay.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    if let Message::Binary(bin) = replay_msg {
        let res = SignalingMessage::decode(&bin[..]).unwrap();
        assert!(matches!(res.content, Some(Content::ErrorMessage(_))));
    } else {
        panic!("Expected ErrorMessage on WS_INIT replay");
    }
}
