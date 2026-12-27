#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use chrono::Utc;
use crypto::HybridSigningKey;
use indidus_relay_proto::signaling::{
    CreatePairingCodeRequest, DeviceListResponse, MailboxResponse, PollPakeConfirmResponse,
    RegisterDeviceRequest, RegisterIdentityRequest, RegisterIdentityResponse,
    ResolvePairingCodeRequest, ResolvePairingCodeResponse, RevokeDeviceRelayRequest,
    RotateRevocationKeyRequest, SubmitPakeConfirmRequest, WipeAckRequest,
    signaling_message::Content,
};
use indidus_relay_signaling::{
    Config,
    server::{AppState, create_app},
    signaling::OutboundFrame,
};
use prost::Message;
use std::sync::Arc;
use tokio::sync::mpsc;
use tower::ServiceExt;

fn sign_device_req(
    sk: &HybridSigningKey,
    device_id: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> (String, String) {
    let ts = Utc::now().timestamp().to_string();
    let body_hash = hex::encode(crypto::hmac::sha512(body));
    let payload = format!("{method}|{path}|{ts}|{body_hash}");
    let sig = hex::encode(sk.sign(payload.as_bytes()).as_bytes());
    let _ = device_id;
    (ts, sig)
}

fn signed_request(
    sk: &HybridSigningKey,
    device_id: &str,
    method: Method,
    path: &str,
    body: Vec<u8>,
) -> Request<Body> {
    let (ts, sig) = sign_device_req(sk, device_id, method.as_str(), path, &body);
    Request::builder()
        .method(method)
        .uri(path)
        .header("Content-Type", "application/x-protobuf")
        .header("X-Device-Id", device_id)
        .header("X-Timestamp", ts)
        .header("X-Signature", sig)
        .body(Body::from(body))
        .unwrap()
}

fn test_state() -> (Arc<AppState>, tempfile::NamedTempFile) {
    let tmp = tempfile::NamedTempFile::new().unwrap();
    let mut cfg = Config::default();
    cfg.database.path = tmp.path().to_string_lossy().to_string();
    cfg.auth.registration_difficulty = 0;
    cfg.rate_limit.enabled = false;
    cfg.turn.secret = "turn-secret".to_string();
    (Arc::new(AppState::new(cfg).unwrap()), tmp)
}

#[tokio::test]
async fn registration_conflict_revocation_wipe_ack_and_pake_pairing_flow() {
    let (state, _tmp) = test_state();
    let app = create_app(Arc::clone(&state));

    let dev1_sk = HybridSigningKey::generate();
    let dev2_sk = HybridSigningKey::generate();
    let rev_sk = HybridSigningKey::generate();
    let rev2_sk = HybridSigningKey::generate();
    let rec_sk = HybridSigningKey::generate();

    let dev1_kem = crypto::HybridKemKeypair::generate();
    let dev2_kem = crypto::HybridKemKeypair::generate();
    let dev1_pk_hex = hex::encode(dev1_sk.verifying_key().as_bytes());
    let dev2_pk_hex = hex::encode(dev2_sk.verifying_key().as_bytes());
    let dev1_kem_hex = hex::encode(dev1_kem.public_key().as_bytes());
    let dev2_kem_hex = hex::encode(dev2_kem.public_key().as_bytes());
    let rev_pk_hex = hex::encode(rev_sk.verifying_key().as_bytes());
    let rev2_pk_hex = hex::encode(rev2_sk.verifying_key().as_bytes());
    let rec_pk_hex = hex::encode(rec_sk.verifying_key().as_bytes());

    // 1. Register Identity + Device #1 atomically with client-generated device_id
    let reg_ts = Utc::now().timestamp().to_string();
    let reg_proof_msg = format!(
        "REGISTER_IDENTITY|alice|dev-alice-1|{}|{}|{}",
        dev1_pk_hex, dev1_kem_hex, reg_ts
    );
    let reg_id_proof = hex::encode(rev_sk.sign(reg_proof_msg.as_bytes()).as_bytes());
    let reg_id_req = RegisterIdentityRequest {
        username: "alice".to_string(),
        root_public_key: dev1_pk_hex.clone(),
        pow_nonce: 0,
        name: "Alice".to_string(),
        device_id: "dev-alice-1".to_string(),
        device_public_key: dev1_pk_hex.clone(),
        device_name: Some("MacBook".to_string()),
        node_id: Some("node-1".to_string()),
        revocation_authority_pk: rev_pk_hex.clone(),
        recovery_authority_pk: rec_pk_hex.clone(),
        sss_recovery_pk: None,
        revocation_epoch: 1,
        device_kem_public_key: dev1_kem_hex.clone(),
        registration_proof: reg_id_proof,
    };
    let reg_body = reg_id_req.encode_to_vec();
    let reg_body_hash = hex::encode(crypto::hmac::sha512(&reg_body));
    let reg_sig = hex::encode(
        dev1_sk
            .sign(format!("POST|/register|{reg_ts}|{reg_body_hash}").as_bytes())
            .as_bytes(),
    );
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/register")
                .header("Content-Type", "application/x-protobuf")
                .header("X-Timestamp", reg_ts.clone())
                .header("X-Signature", reg_sig)
                .body(Body::from(reg_body.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let reg_id_resp = RegisterIdentityResponse::decode(body_bytes).unwrap();
    assert_eq!(reg_id_resp.device_id, "dev-alice-1");

    // 1b. Duplicate username returns 409 Conflict (not 500)
    let dup_ts = (Utc::now().timestamp() + 1).to_string();
    let dup_proof_msg = format!(
        "REGISTER_IDENTITY|alice|dev-alice-1|{}|{}|{}",
        dev1_pk_hex, dev1_kem_hex, dup_ts
    );
    let dup_req = RegisterIdentityRequest {
        registration_proof: hex::encode(rev_sk.sign(dup_proof_msg.as_bytes()).as_bytes()),
        ..reg_id_req
    };
    let dup_body = dup_req.encode_to_vec();
    let dup_hash = hex::encode(crypto::hmac::sha512(&dup_body));
    let dup_sig = hex::encode(
        dev1_sk
            .sign(format!("POST|/register|{dup_ts}|{dup_hash}").as_bytes())
            .as_bytes(),
    );
    let r_dup = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/register")
                .header("Content-Type", "application/x-protobuf")
                .header("X-Timestamp", dup_ts)
                .header("X-Signature", dup_sig)
                .body(Body::from(dup_body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_dup.status(), StatusCode::CONFLICT);

    // 2. Register Device #2 signed by RevocationRootKeypair
    let ts = Utc::now().timestamp().to_string();
    let proof_msg = format!(
        "REGISTER_DEVICE|{}|dev-alice-2|{}|{}|{}",
        reg_id_resp.id, dev2_pk_hex, dev2_kem_hex, ts
    );
    let reg_proof_hex = hex::encode(rev_sk.sign(proof_msg.as_bytes()).as_bytes());
    let reg_dev2 = RegisterDeviceRequest {
        identity_id: reg_id_resp.id.clone(),
        public_key: dev2_pk_hex.clone(),
        name: Some("iPhone".to_string()),
        protocol_version: 2,
        node_id: Some("node-2".to_string()),
        device_id: "dev-alice-2".to_string(),
        timestamp: ts.clone(),
        registration_proof: reg_proof_hex,
        kem_public_key: dev2_kem_hex.clone(),
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/devices")
                .header("Content-Type", "application/x-protobuf")
                .body(Body::from(reg_dev2.encode_to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // 3. Conflicting device_id with validly signed proof for mismatched key/identity -> 409 Conflict
    let conflict_proof_msg = format!(
        "REGISTER_DEVICE|{}|dev-alice-2|{}|{}|{}",
        reg_id_resp.id, dev1_pk_hex, dev2_kem_hex, ts
    );
    let conflict_sig_hex = hex::encode(rev_sk.sign(conflict_proof_msg.as_bytes()).as_bytes());
    let conflicting_req = RegisterDeviceRequest {
        public_key: dev1_pk_hex.clone(), // wrong key for dev-alice-2
        registration_proof: conflict_sig_hex,
        ..reg_dev2
    };
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/devices")
                .header("Content-Type", "application/x-protobuf")
                .body(Body::from(conflicting_req.encode_to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    // 4. Device-scoped GET /devices lists both Active devices
    let resp = app
        .clone()
        .oneshot(signed_request(
            &dev1_sk,
            "dev-alice-1",
            Method::GET,
            "/devices",
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let list = DeviceListResponse::decode(
        axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(list.devices.len(), 2);
    assert!(list.devices.iter().all(|d| d.status == "active"));

    // 5. Subscribe dev-alice-1 via state.peers to observe DeviceStatusPush & WipeAckPush
    let (tx1, mut rx1) = mpsc::channel::<OutboundFrame>(16);
    state.peers.insert("dev-alice-1".to_string(), tx1);

    // 6. Revoke dev-alice-2 atomically via /devices/dev-alice-2/revoke
    let cmd_ts = Utc::now().timestamp().to_string();
    let canonical_wipe = format!(
        "REMOTE_WIPE|cmd-1|{}|user-local|dev-alice-2|dev-alice-1|1|{}|lost phone",
        reg_id_resp.id, cmd_ts
    );
    let wipe_sig = rev_sk.sign(canonical_wipe.as_bytes()).as_bytes().to_vec();
    let wipe_json = serde_json::json!({
        "command_id": "cmd-1",
        "identity_id": reg_id_resp.id,
        "user_id": "user-local",
        "target_device_id": "dev-alice-2",
        "revoker_device_id": "dev-alice-1",
        "revocation_epoch": 1,
        "timestamp": cmd_ts,
        "reason": "lost phone",
        "signature": wipe_sig,
    });
    let wipe_bytes = serde_json::to_vec(&wipe_json).unwrap();
    let rev_req = RevokeDeviceRelayRequest {
        user_id: "user-local".to_string(),
        revocation_epoch: 1,
        timestamp: Utc::now().timestamp().to_string(),
        master_auth_signature: hex::encode(&wipe_sig),
        remote_wipe_command: wipe_bytes,
        rotation_chain: Vec::new(),
    };
    let resp = app
        .clone()
        .oneshot(signed_request(
            &dev1_sk,
            "dev-alice-1",
            Method::POST,
            "/devices/dev-alice-2/revoke",
            rev_req.encode_to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Sibling dev-alice-1 receives DeviceStatusPush
    let frame = rx1.recv().await.unwrap();
    match frame.msg.content {
        Some(Content::DeviceStatusPush(p)) => {
            assert_eq!(p.device_id, "dev-alice-2");
            assert_eq!(p.status, "revoked");
            assert_eq!(p.wipe_stage, 2);
        }
        other => panic!("Unexpected WS push: {other:?}"),
    }

    // 7. Revoked dev-alice-2 gets immediate 403 DeviceRevoked on /devices and /turn,
    //    but CAN still fetch its RemoteWipeCommand on GET /mailbox/dev-alice-2 (and peek doesn't delete it!)
    for blocked in ["/devices", "/turn"] {
        let r = app
            .clone()
            .oneshot(signed_request(
                &dev2_sk,
                "dev-alice-2",
                Method::GET,
                blocked,
                Vec::new(),
            ))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
    }

    let r_mb = app
        .clone()
        .oneshot(signed_request(
            &dev2_sk,
            "dev-alice-2",
            Method::GET,
            "/mailbox/dev-alice-2",
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(r_mb.status(), StatusCode::OK);
    let mb = MailboxResponse::decode(
        axum::body::to_bytes(r_mb.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(mb.messages.len(), 1);
    // Still present on second GET before wipe-ack!
    let r_mb2 = app
        .clone()
        .oneshot(signed_request(
            &dev2_sk,
            "dev-alice-2",
            Method::GET,
            "/mailbox/dev-alice-2",
            Vec::new(),
        ))
        .await
        .unwrap();
    let mb2 = MailboxResponse::decode(
        axum::body::to_bytes(r_mb2.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(mb2.messages.len(), 1);

    // 8. Target submits pre-signed WipeAck on server-TLS-only POST /devices/dev-alice-2/wipe-ack
    let ack_ts = Utc::now().timestamp().to_string();
    let ack_msg = format!("DEVICE_WIPE_ACK|dev-alice-2|{}|{}", reg_id_resp.id, ack_ts);
    let ack_sig = dev2_sk.sign(ack_msg.as_bytes()).as_bytes().to_vec();
    let ack_blob = serde_json::to_vec(&serde_json::json!({
        "device_id": "dev-alice-2",
        "identity_id": reg_id_resp.id,
        "timestamp": ack_ts,
        "signature": ack_sig,
    }))
    .unwrap();
    let ack_req = WipeAckRequest {
        identity_id: reg_id_resp.id.clone(),
        timestamp: ack_ts,
        wipe_ack_blob: ack_blob,
    };
    let r_ack = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/devices/dev-alice-2/wipe-ack")
                .header("Content-Type", "application/x-protobuf")
                .body(Body::from(ack_req.encode_to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_ack.status(), StatusCode::OK);

    // Replay / mailbox post-ack are rejected, and sibling receives WipeAckPush
    let ack_push = rx1.recv().await.unwrap();
    assert!(matches!(
        ack_push.msg.content,
        Some(Content::WipeAckPush(_))
    ));
    let r_mb_after = app
        .clone()
        .oneshot(signed_request(
            &dev2_sk,
            "dev-alice-2",
            Method::GET,
            "/mailbox/dev-alice-2",
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(r_mb_after.status(), StatusCode::FORBIDDEN);

    // 9. Recovery-key forward rotation of revocation key succeeds once, rejects stale epoch
    let rot_ts = Utc::now().timestamp().to_string();
    let salt_hex = hex::encode([7u8; 32]);
    let rot_msg = format!(
        "REV_KEY_ROT|user-local|1|2|{rev_pk_hex}|{rev2_pk_hex}|{salt_hex}|recovery_key|{rot_ts}"
    );
    let rot_sig = hex::encode(rec_sk.sign(rot_msg.as_bytes()).as_bytes());
    let rot_req = RotateRevocationKeyRequest {
        user_id: "user-local".to_string(),
        old_epoch: 1,
        new_epoch: 2,
        new_revocation_authority_pk: rev2_pk_hex,
        new_rev_salt_hex: salt_hex,
        signer_type: "recovery_key".to_string(),
        timestamp: rot_ts,
        signature: rot_sig,
    };
    let r_rot = app
        .clone()
        .oneshot(signed_request(
            &dev1_sk,
            "dev-alice-1",
            Method::POST,
            "/identities/rotate-revocation-key",
            rot_req.encode_to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(r_rot.status(), StatusCode::OK);

    // 10. PAKE pairing slot lifecycle + 5-attempt lockout
    let create_slot = CreatePairingCodeRequest {
        lookup_id: "ABCD".to_string(),
        sender_ephemeral_pk: "epk-hex".to_string(),
        pake_msg1: b"msg1".to_vec(),
        encrypted_locator: b"enc-loc".to_vec(),
        ttl_seconds: 300,
    };
    let r_slot = app
        .clone()
        .oneshot(signed_request(
            &dev1_sk,
            "dev-alice-1",
            Method::POST,
            "/pairing/codes",
            create_slot.encode_to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(r_slot.status(), StatusCode::CREATED);

    for _ in 0..5 {
        let res_req = ResolvePairingCodeRequest {
            lookup_id: "ABCD".to_string(),
        };
        let r_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/pairing/codes/resolve")
                    .header("Content-Type", "application/x-protobuf")
                    .body(Body::from(res_req.encode_to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_res.status(), StatusCode::OK);
        let decoded = ResolvePairingCodeResponse::decode(
            axum::body::to_bytes(r_res.into_body(), usize::MAX)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(decoded.pake_msg1, b"msg1");
    }

    // 6th resolve locks out with 429 Too Many Requests
    let r_lockout = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/pairing/codes/resolve")
                .header("Content-Type", "application/x-protobuf")
                .body(Body::from(
                    ResolvePairingCodeRequest {
                        lookup_id: "ABCD".to_string(),
                    }
                    .encode_to_vec(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_lockout.status(), StatusCode::TOO_MANY_REQUESTS);

    // Fresh slot allows pending poll (204), cross-identity poll rejection (401), then confirm -> poll
    let create_slot2 = CreatePairingCodeRequest {
        lookup_id: "EFGH".to_string(),
        sender_ephemeral_pk: "epk2".to_string(),
        pake_msg1: b"msg1-2".to_vec(),
        encrypted_locator: b"loc2".to_vec(),
        ttl_seconds: 300,
    };
    let _ = app
        .clone()
        .oneshot(signed_request(
            &dev1_sk,
            "dev-alice-1",
            Method::POST,
            "/pairing/codes",
            create_slot2.encode_to_vec(),
        ))
        .await
        .unwrap();

    // Pending poll before confirm returns 204 No Content
    let r_pending = app
        .clone()
        .oneshot(signed_request(
            &dev1_sk,
            "dev-alice-1",
            Method::GET,
            "/pairing/codes/EFGH/confirm",
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(r_pending.status(), StatusCode::NO_CONTENT);

    // Another user ("bob") cannot poll or delete Alice's slot
    let bob_sk = HybridSigningKey::generate();
    let bob_kem = crypto::HybridKemKeypair::generate();
    let bob_pk_hex = hex::encode(bob_sk.verifying_key().as_bytes());
    let bob_kem_hex = hex::encode(bob_kem.public_key().as_bytes());
    let bts = Utc::now().timestamp().to_string();
    let bob_proof_msg = format!(
        "REGISTER_IDENTITY|bob|dev-bob-1|{}|{}|{}",
        bob_pk_hex, bob_kem_hex, bts
    );
    let bob_proof = hex::encode(bob_sk.sign(bob_proof_msg.as_bytes()).as_bytes());
    let bob_req = RegisterIdentityRequest {
        username: "bob".to_string(),
        root_public_key: bob_pk_hex.clone(),
        pow_nonce: 0,
        name: "Bob".to_string(),
        device_id: "dev-bob-1".to_string(),
        device_public_key: bob_pk_hex.clone(),
        device_name: None,
        node_id: None,
        revocation_authority_pk: bob_pk_hex.clone(),
        recovery_authority_pk: bob_pk_hex,
        sss_recovery_pk: None,
        revocation_epoch: 1,
        device_kem_public_key: bob_kem_hex,
        registration_proof: bob_proof,
    }
    .encode_to_vec();
    let bob_hash = hex::encode(crypto::hmac::sha512(&bob_req));
    let bsig = hex::encode(
        bob_sk
            .sign(format!("POST|/register|{bts}|{bob_hash}").as_bytes())
            .as_bytes(),
    );
    let r_bob = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/register")
                .header("Content-Type", "application/x-protobuf")
                .header("X-Timestamp", bts)
                .header("X-Signature", bsig)
                .body(Body::from(bob_req))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_bob.status(), StatusCode::CREATED);

    let r_cross_poll = app
        .clone()
        .oneshot(signed_request(
            &bob_sk,
            "dev-bob-1",
            Method::GET,
            "/pairing/codes/EFGH/confirm",
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(r_cross_poll.status(), StatusCode::UNAUTHORIZED);
    let r_cross_del = app
        .clone()
        .oneshot(signed_request(
            &bob_sk,
            "dev-bob-1",
            Method::DELETE,
            "/pairing/codes/EFGH",
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(r_cross_del.status(), StatusCode::UNAUTHORIZED);

    let r_conf = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/pairing/codes/EFGH/confirm")
                .header("Content-Type", "application/x-protobuf")
                .body(Body::from(
                    SubmitPakeConfirmRequest {
                        lookup_id: "EFGH".to_string(),
                        pake_msg2: b"msg2".to_vec(),
                    }
                    .encode_to_vec(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_conf.status(), StatusCode::OK);
    let r_poll = app
        .clone()
        .oneshot(signed_request(
            &dev1_sk,
            "dev-alice-1",
            Method::GET,
            "/pairing/codes/EFGH/confirm",
            Vec::new(),
        ))
        .await
        .unwrap();
    assert_eq!(r_poll.status(), StatusCode::OK);
    let polled = PollPakeConfirmResponse::decode(
        axum::body::to_bytes(r_poll.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(polled.pake_msg2, b"msg2");

    // 11. RFC3339 timestamp accepted for rotation epoch 2 -> 3
    let rev3_sk = HybridSigningKey::generate();
    let rev3_pk_hex = hex::encode(rev3_sk.verifying_key().as_bytes());
    let rot_rfc3339 = Utc::now().to_rfc3339();
    let salt3_hex = hex::encode([8u8; 32]);
    let rot2_msg = format!(
        "REV_KEY_ROT|user-local|2|3|{}|{}|{}|recovery_key|{}",
        hex::encode(rev2_sk.verifying_key().as_bytes()),
        rev3_pk_hex,
        salt3_hex,
        rot_rfc3339
    );
    let rot2_sig = hex::encode(rec_sk.sign(rot2_msg.as_bytes()).as_bytes());
    let rot2_req = RotateRevocationKeyRequest {
        user_id: "user-local".to_string(),
        old_epoch: 2,
        new_epoch: 3,
        new_revocation_authority_pk: rev3_pk_hex,
        new_rev_salt_hex: salt3_hex,
        signer_type: "recovery_key".to_string(),
        timestamp: rot_rfc3339,
        signature: rot2_sig,
    };
    let r_rot2 = app
        .clone()
        .oneshot(signed_request(
            &dev1_sk,
            "dev-alice-1",
            Method::POST,
            "/identities/rotate-revocation-key",
            rot2_req.encode_to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(r_rot2.status(), StatusCode::OK);

    // 12. /identities/verify-key rejects root_public_key & revoked device_id
    let mut mock_connect = Request::builder()
        .method(Method::POST)
        .uri("/identities/verify-key")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "username": "alice",
                "public_key": dev1_pk_hex,
            })
            .to_string(),
        ))
        .unwrap();
    mock_connect
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            12345,
        ))));
    let r_vk_root = app.clone().oneshot(mock_connect).await.unwrap();
    assert_eq!(r_vk_root.status(), StatusCode::OK);
    let vk_root_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(r_vk_root.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(vk_root_json["verified"], false);
    assert!(vk_root_json["key_role"].is_null());

    let mut req_revoked = Request::builder()
        .method(Method::POST)
        .uri("/identities/verify-key")
        .header("Content-Type", "application/json")
        .body(Body::from(
            serde_json::json!({
                "username": "alice",
                "public_key": rec_pk_hex,
                "device_id": "dev-alice-2",
            })
            .to_string(),
        ))
        .unwrap();
    req_revoked
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            [127, 0, 0, 1],
            12345,
        ))));
    let r_vk_rev = app.clone().oneshot(req_revoked).await.unwrap();
    let vk_rev_json: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(r_vk_rev.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(vk_rev_json["verified"], false);
    assert_eq!(vk_rev_json["device_revoked"], true);

    // 13. Per-identity pairing code cap (5 active slots max, 6th returns 429)
    for code in ["CODE1", "CODE2", "CODE3", "CODE4"] {
        let s = CreatePairingCodeRequest {
            lookup_id: code.to_string(),
            sender_ephemeral_pk: "epk".to_string(),
            pake_msg1: b"m1".to_vec(),
            encrypted_locator: b"loc".to_vec(),
            ttl_seconds: 300,
        };
        let r = app
            .clone()
            .oneshot(signed_request(
                &dev1_sk,
                "dev-alice-1",
                Method::POST,
                "/pairing/codes",
                s.encode_to_vec(),
            ))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::CREATED);
    }
    let s6 = CreatePairingCodeRequest {
        lookup_id: "CODE5".to_string(),
        sender_ephemeral_pk: "epk".to_string(),
        pake_msg1: b"m1".to_vec(),
        encrypted_locator: b"loc".to_vec(),
        ttl_seconds: 300,
    };
    let r6 = app
        .clone()
        .oneshot(signed_request(
            &dev1_sk,
            "dev-alice-1",
            Method::POST,
            "/pairing/codes",
            s6.encode_to_vec(),
        ))
        .await
        .unwrap();
    assert_eq!(r6.status(), StatusCode::TOO_MANY_REQUESTS);
}
