#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
use chrono::DateTime;
use common::{
    TestServer, generate_signature, make_register_req, signed_register_request, solve_pow,
};
use crypto::HybridSigningKey;
use indidus_relay_proto::signaling::{
    AcceptCollectionInviteRequest, ApproveCollectionInviteRequest, AttachmentChunkResponse,
    AttachmentChunkUploadRequest, AttachmentInitRequest, AttachmentInitResponse,
    AttachmentStatusResponse, CollectionEpochSnapshot, CollectionInviteRequest,
    CollectionInvitesList, CollectionKeyEnvelope, CollectionKeyEnvelopesList,
    CollectionMembersList, CollectionOp, CollectionOpsBatch, CollectionOpsResponse,
    CollectionTombstone, CreateCollectionRequest, ErrorResponse, RegisterIdentityResponse,
    RelayCapabilitiesResponse, RevocationRotationsList, RotateRevocationKeyRequest,
    UpdateCollectionMemberRoleRequest,
};
use indidus_relay_signaling::attachments_db::AttachmentsDb;
use indidus_relay_signaling::db::Db;
use prost::Message;
use reqwest::{Client, StatusCode};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

async fn register_user(
    client: &Client,
    url: &str,
    username: &str,
    difficulty: u32,
) -> (String, String, String, HybridSigningKey) {
    let sk = HybridSigningKey::generate();
    let pk_hex = hex::encode(sk.verifying_key().as_bytes());
    let pow = solve_pow(username, difficulty);
    let device_id = format!("dev-{username}");

    let req = make_register_req(username, &pk_hex, pow, &device_id);
    let resp = signed_register_request(client, url, &sk, &req)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let reg = RegisterIdentityResponse::decode(resp.bytes().await.unwrap()).unwrap();
    (reg.id, device_id, pk_hex, sk)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn build_create_req(
    collection_id: &str,
    identity_id: &str,
    device_id: &str,
    signer: &HybridSigningKey,
) -> CreateCollectionRequest {
    let cid = Uuid::parse_str(collection_id).unwrap();
    let mut transcript = Vec::new();
    transcript.extend_from_slice(b"indidus-col-create-v1:");
    transcript.extend_from_slice(cid.as_bytes());
    push_lp(&mut transcript, identity_id.as_bytes());
    push_lp(&mut transcript, device_id.as_bytes());
    let sig = signer.sign(&transcript).to_bytes();
    CreateCollectionRequest {
        collection_id: collection_id.to_string(),
        signature: sig,
    }
}

fn build_op(
    collection_id: &str,
    epoch: u64,
    op_id: &str,
    signer_identity_id: &str,
    signer_device_id: &str,
    fp: &[u8],
    encrypted_op: &[u8],
    signer: &HybridSigningKey,
) -> CollectionOp {
    let cid = Uuid::parse_str(collection_id).unwrap();
    let mut transcript = Vec::new();
    transcript.extend_from_slice(b"indidus-col-op-v1:");
    transcript.extend_from_slice(cid.as_bytes());
    transcript.extend_from_slice(&epoch.to_be_bytes());
    push_lp(&mut transcript, op_id.as_bytes());
    push_lp(&mut transcript, signer_identity_id.as_bytes());
    push_lp(&mut transcript, signer_device_id.as_bytes());
    push_lp(&mut transcript, fp);
    push_lp(&mut transcript, encrypted_op);
    let sig = signer.sign(&transcript).to_bytes();
    CollectionOp {
        collection_id: collection_id.to_string(),
        epoch,
        seq: 0,
        op_id: op_id.to_string(),
        signer_identity_id: signer_identity_id.to_string(),
        signer_device_id: signer_device_id.to_string(),
        epoch_key_fingerprint: fp.to_vec(),
        encrypted_op: encrypted_op.to_vec(),
        signature: sig,
        created_at: "2026-12-25T12:00:00Z".to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_snapshot(
    collection_id: &str,
    epoch: u64,
    parent_epoch: u64,
    parent_through_seq: u64,
    rotation_generation: u64,
    fp: &[u8],
    through_seq: u64,
    allow_offline: bool,
    rotation_pending: bool,
    signer_identity_id: &str,
    signer_device_id: &str,
    signer: &HybridSigningKey,
    payload: &[u8],
    created_at: &str,
) -> CollectionEpochSnapshot {
    let cid = Uuid::parse_str(collection_id).unwrap();
    let parsed_ts = DateTime::parse_from_rfc3339(created_at).unwrap();
    let created_at_nanos = i128::from(parsed_ts.timestamp()) * 1_000_000_000
        + i128::from(parsed_ts.timestamp_subsec_nanos());
    let vk_bytes = signer.verifying_key().to_bytes();

    let mut transcript = Vec::with_capacity(192 + payload.len());
    transcript.extend_from_slice(b"indidus-col-snapshot-v2:");
    transcript.extend_from_slice(cid.as_bytes());
    transcript.extend_from_slice(&epoch.to_be_bytes());
    transcript.extend_from_slice(&parent_epoch.to_be_bytes());
    transcript.extend_from_slice(&parent_through_seq.to_be_bytes());
    transcript.extend_from_slice(&rotation_generation.to_be_bytes());
    push_lp(&mut transcript, fp);
    transcript.extend_from_slice(&through_seq.to_be_bytes());
    transcript.push(u8::from(allow_offline));
    transcript.push(u8::from(rotation_pending));
    push_lp(&mut transcript, signer_identity_id.as_bytes());
    push_lp(&mut transcript, signer_device_id.as_bytes());
    push_lp(&mut transcript, &vk_bytes);
    transcript.extend_from_slice(&created_at_nanos.to_be_bytes());
    push_lp(&mut transcript, payload);

    let sig = signer.sign(&transcript).to_bytes();
    CollectionEpochSnapshot {
        collection_id: collection_id.to_string(),
        epoch,
        parent_epoch,
        parent_through_seq,
        rotation_generation,
        epoch_key_fingerprint: fp.to_vec(),
        through_seq,
        allow_offline_access: allow_offline,
        rotation_pending,
        signer_identity_id: signer_identity_id.to_string(),
        signer_device_id: signer_device_id.to_string(),
        signer_verifying_key: vk_bytes,
        snapshot_blob: payload.to_vec(),
        signature: sig,
        created_at: created_at.to_string(),
    }
}

fn build_tombstone(
    collection_id: &str,
    identity_id: &str,
    device_id: &str,
    blob: &[u8],
    deleted_at: &str,
    signer: &HybridSigningKey,
) -> CollectionTombstone {
    let cid = Uuid::parse_str(collection_id).unwrap();
    let mut transcript = Vec::new();
    transcript.extend_from_slice(b"indidus-col-tombstone-v1:");
    transcript.extend_from_slice(cid.as_bytes());
    push_lp(&mut transcript, identity_id.as_bytes());
    push_lp(&mut transcript, device_id.as_bytes());
    push_lp(&mut transcript, blob);
    push_lp(&mut transcript, deleted_at.as_bytes());
    CollectionTombstone {
        collection_id: collection_id.to_string(),
        deleted_by_identity_id: identity_id.to_string(),
        deleted_by_device_id: device_id.to_string(),
        tombstone_blob: blob.to_vec(),
        signature: signer.sign(&transcript).to_bytes(),
        deleted_at: deleted_at.to_string(),
    }
}

fn signed_send(
    client: &Client,
    method: reqwest::Method,
    url: &str,
    path: &str,
    device_id: &str,
    sk: &HybridSigningKey,
    ts: u64,
    body: Vec<u8>,
) -> reqwest::RequestBuilder {
    let sig = generate_signature(&*sk.to_seed_bytes(), method.as_str(), path, ts, &body);
    client
        .request(method, url)
        .header("X-Device-Id", device_id)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .header("Content-Type", "application/x-protobuf")
        .body(body)
}

#[tokio::test]
async fn test_capabilities_invites_approval_4_roles_cas_ops_and_tombstone() {
    let server = TestServer::spawn_without_rate_limit().await;
    let client = Client::new();
    let diff = server.config.auth.registration_difficulty;

    // 1. Unauthenticated GET /capabilities
    let cap_resp = client.get(server.url("/capabilities")).send().await.unwrap();
    assert_eq!(cap_resp.status(), StatusCode::OK);
    let caps = RelayCapabilitiesResponse::decode(cap_resp.bytes().await.unwrap()).unwrap();
    assert_eq!(caps.schema_version, 3);
    assert_eq!(caps.max_snapshot_bytes, 5 * 1024 * 1024);
    assert_eq!(caps.max_attachment_bytes, 10 * 1024 * 1024);
    assert_eq!(caps.attachment_chunk_bytes, 512 * 1024);

    let (alice_id, alice_dev, _alice_pk, alice_key) =
        register_user(&client, &server.url("/register"), "alice_v3", diff).await;
    let (bob_id, bob_dev, _bob_pk, bob_key) =
        register_user(&client, &server.url("/register"), "bob_v3", diff).await;
    let (carol_id, carol_dev, _carol_pk, carol_key) =
        register_user(&client, &server.url("/register"), "carol_v3", diff).await;
    let (eve_id, eve_dev, _eve_pk, eve_key) =
        register_user(&client, &server.url("/register"), "eve_v3", diff).await;

    let col_id = Uuid::new_v4().to_string();
    let fp_e1 = vec![0x11u8; 16];
    let fp_e2 = vec![0x22u8; 16];

    // 2. Explicit collection creation + squatting prevention
    let create_req = build_create_req(&col_id, &alice_id, &alice_dev, &alice_key);
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url("/collections"),
        "/collections",
        &alice_dev,
        &alice_key,
        now_secs(),
        create_req.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);

    // Duplicate create rejected (409)
    let dup_req = build_create_req(&col_id, &eve_id, &eve_dev, &eve_key);
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url("/collections"),
        "/collections",
        &eve_dev,
        &eve_key,
        now_secs() + 1,
        dup_req.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    // Initial epoch=1 snapshot
    let snap_path = format!("/collections/{col_id}/snapshot");
    let snap_e1 = build_snapshot(
        &col_id,
        1,
        0,
        0,
        0,
        &fp_e1,
        0,
        true,
        false,
        &alice_id,
        &alice_dev,
        &alice_key,
        b"snap-e1",
        "2026-12-25T12:00:00Z",
    );
    let resp = signed_send(
        &client,
        reqwest::Method::PUT,
        &server.url(&snap_path),
        &snap_path,
        &alice_dev,
        &alice_key,
        now_secs() + 2,
        snap_e1.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // DELETE /collections/{id}/snapshot must be removed (405 Method Not Allowed)
    let resp = signed_send(
        &client,
        reqwest::Method::DELETE,
        &server.url(&snap_path),
        &snap_path,
        &alice_dev,
        &alice_key,
        now_secs() + 3,
        vec![],
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);

    // 3. Invite Bob as Admin (QR single-use) -> accept sets awaiting_approval (NOT a member yet!)
    let invite_req = CollectionInviteRequest {
        collection_id: col_id.clone(),
        invitee_username: String::new(),
        role: "admin".to_string(),
        invite_ticket_blob: b"qr-ticket".to_vec(),
        mode: "qr_single_use".to_string(),
        expires_at: None,
    };
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url("/collections/invites"),
        "/collections/invites",
        &alice_dev,
        &alice_key,
        now_secs() + 4,
        invite_req.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let bob_invite_id = resp.text().await.unwrap();

    let accept_path = format!("/collections/invites/{bob_invite_id}/accept");
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url(&accept_path),
        &accept_path,
        &bob_dev,
        &bob_key,
        now_secs() + 5,
        AcceptCollectionInviteRequest {
            acceptance_blob: b"bob-accept".to_vec(),
        }
        .encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Single-use: Eve trying to accept same QR invite fails
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url(&accept_path),
        &accept_path,
        &eve_dev,
        &eve_key,
        now_secs() + 6,
        AcceptCollectionInviteRequest {
            acceptance_blob: b"eve-accept".to_vec(),
        }
        .encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    // Bob is NOT in collection_members until Owner approves -> GET snapshot returns 401
    let resp = signed_send(
        &client,
        reqwest::Method::GET,
        &server.url(&snap_path),
        &snap_path,
        &bob_dev,
        &bob_key,
        now_secs() + 7,
        vec![],
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Alice sees awaiting_approval invite in managed scope
    let resp = signed_send(
        &client,
        reqwest::Method::GET,
        &server.url("/collections/invites?scope=managed"),
        "/collections/invites",
        &alice_dev,
        &alice_key,
        now_secs() + 8,
        vec![],
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let managed = CollectionInvitesList::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(managed.invites.len(), 1);
    assert_eq!(managed.invites[0].status, "awaiting_approval");

    // Alice approves Bob atomically with key envelope
    let approve_path = format!("/collections/invites/{bob_invite_id}/approve");
    let approve_req = ApproveCollectionInviteRequest {
        envelopes: vec![CollectionKeyEnvelope {
            collection_id: col_id.clone(),
            epoch: 1,
            epoch_key_fingerprint: fp_e1.clone(),
            identity_id: bob_id.clone(),
            device_id: bob_dev.clone(),
            sender_device_id: alice_dev.clone(),
            sender_verifying_key: alice_key.verifying_key().to_bytes(),
            wrapped_collection_key: b"wrapped-for-bob".to_vec(),
            created_at: "2026-12-25T12:00:01Z".to_string(),
        }],
    };
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url(&approve_path),
        &approve_path,
        &alice_dev,
        &alice_key,
        now_secs() + 9,
        approve_req.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Bob can now fetch his envelope
    let env_path = format!("/collections/{col_id}/envelopes");
    let resp = signed_send(
        &client,
        reqwest::Method::GET,
        &server.url(&env_path),
        &env_path,
        &bob_dev,
        &bob_key,
        now_secs() + 10,
        vec![],
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let envs = CollectionKeyEnvelopesList::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(envs.envelopes.len(), 1);
    assert_eq!(envs.envelopes[0].wrapped_collection_key, b"wrapped-for-bob");

    // 4. Invite Carol as Viewer via direct_trusted; approve -> verify Viewer cannot POST /ops
    let carol_inv = CollectionInviteRequest {
        collection_id: col_id.clone(),
        invitee_username: "carol_v3".to_string(),
        role: "viewer".to_string(),
        invite_ticket_blob: b"direct-ticket".to_vec(),
        mode: "direct_trusted".to_string(),
        expires_at: None,
    };
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url("/collections/invites"),
        "/collections/invites",
        &bob_dev, // Admin can invite viewer!
        &bob_key,
        now_secs() + 11,
        carol_inv.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let carol_inv_id = resp.text().await.unwrap();

    let carol_accept = format!("/collections/invites/{carol_inv_id}/accept");
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url(&carol_accept),
        &carol_accept,
        &carol_dev,
        &carol_key,
        now_secs() + 12,
        AcceptCollectionInviteRequest {
            acceptance_blob: b"carol-accept".to_vec(),
        }
        .encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let carol_approve = format!("/collections/invites/{carol_inv_id}/approve");
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url(&carol_approve),
        &carol_approve,
        &bob_dev,
        &bob_key,
        now_secs() + 13,
        ApproveCollectionInviteRequest { envelopes: vec![] }.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Members list returns identity_id + recovery tuple
    let members_path = format!("/collections/{col_id}/members");
    let resp = signed_send(
        &client,
        reqwest::Method::GET,
        &server.url(&members_path),
        &members_path,
        &alice_dev,
        &alice_key,
        now_secs() + 14,
        vec![],
    )
    .send()
    .await
    .unwrap();
    let members = CollectionMembersList::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(members.members.len(), 3);
    assert!(members.members.iter().any(|m| m.identity_id == carol_id && m.role == "viewer"));

    // Viewer rejected (403) on POST /ops
    let ops_path = format!("/collections/{col_id}/ops");
    let viewer_op = build_op(
        &col_id,
        1,
        "op-viewer-1",
        &carol_id,
        &carol_dev,
        &fp_e1,
        b"blocked",
        &carol_key,
    );
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url(&ops_path),
        &ops_path,
        &carol_dev,
        &carol_key,
        now_secs() + 15,
        CollectionOpsBatch { ops: vec![viewer_op] }.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // 5. Alice posts batch of 2 ops under epoch 1 -> seq 1, 2
    let op1 = build_op(&col_id, 1, "op-1", &alice_id, &alice_dev, &fp_e1, b"ct1", &alice_key);
    let op2 = build_op(&col_id, 1, "op-2", &alice_id, &alice_dev, &fp_e1, b"ct2", &alice_key);
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url(&ops_path),
        &ops_path,
        &alice_dev,
        &alice_key,
        now_secs() + 16,
        CollectionOpsBatch { ops: vec![op1, op2] }.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let ops_resp = CollectionOpsResponse::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(ops_resp.latest_seq, 2);
    assert_eq!(ops_resp.ops[0].seq, 1);
    assert_eq!(ops_resp.ops[1].seq, 2);

    // 6. Dual-Admin CAS race: stale parent_through_seq fails with 409 CAS_CONFLICT
    let stale_bump = build_snapshot(
        &col_id,
        2,
        1,
        0, // stale! seq 2 already exists
        0,
        &fp_e2,
        0,
        true,
        false,
        &bob_id,
        &bob_dev,
        &bob_key,
        b"snap-e2-loser",
        "2026-12-25T12:01:00Z",
    );
    let resp = signed_send(
        &client,
        reqwest::Method::PUT,
        &server.url(&snap_path),
        &snap_path,
        &bob_dev,
        &bob_key,
        now_secs() + 17,
        stale_bump.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let err = ErrorResponse::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(err.code.as_deref(), Some("CAS_CONFLICT"));
    assert_eq!(err.current_through_seq, Some(2));

    // Winning Admin commits epoch 2 with parent_through_seq=2
    let winning_bump = build_snapshot(
        &col_id,
        2,
        1,
        2,
        0,
        &fp_e2,
        0,
        true,
        false,
        &alice_id,
        &alice_dev,
        &alice_key,
        b"snap-e2-winner",
        "2026-12-25T12:01:01Z",
    );
    let resp = signed_send(
        &client,
        reqwest::Method::PUT,
        &server.url(&snap_path),
        &snap_path,
        &alice_dev,
        &alice_key,
        now_secs() + 18,
        winning_bump.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Offline op tagged epoch=1 returns 409 EPOCH_STALE
    let stale_op = build_op(&col_id, 1, "op-stale", &bob_id, &bob_dev, &fp_e1, b"ct-old", &bob_key);
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url(&ops_path),
        &ops_path,
        &bob_dev,
        &bob_key,
        now_secs() + 19,
        CollectionOpsBatch { ops: vec![stale_op] }.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
    let err = ErrorResponse::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(err.code.as_deref(), Some("EPOCH_STALE"));
    assert_eq!(err.current_epoch, Some(2));

    // 7. Promote Carol -> Editor so she can participate, then demote back -> Viewer triggers rotation_pending
    let carol_member_path = format!("/collections/{col_id}/members/{carol_id}");
    let resp = signed_send(
        &client,
        reqwest::Method::PATCH,
        &server.url(&carol_member_path),
        &carol_member_path,
        &alice_dev,
        &alice_key,
        now_secs() + 20,
        UpdateCollectionMemberRoleRequest {
            role: "editor".to_string(),
        }
        .encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = signed_send(
        &client,
        reqwest::Method::PATCH,
        &server.url(&carol_member_path),
        &carol_member_path,
        &alice_dev,
        &alice_key,
        now_secs() + 21,
        UpdateCollectionMemberRoleRequest {
            role: "viewer".to_string(),
        }
        .encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = signed_send(
        &client,
        reqwest::Method::GET,
        &server.url(&snap_path),
        &snap_path,
        &alice_dev,
        &alice_key,
        now_secs() + 22,
        vec![],
    )
    .send()
    .await
    .unwrap();
    let snap = CollectionEpochSnapshot::decode(resp.bytes().await.unwrap()).unwrap();
    assert!(snap.rotation_pending);
    assert_eq!(snap.rotation_generation, 1);

    // 8. Resumable attachments (init, chunk upload, idempotent retry, hash mismatch 409, status, complete, get, delete)
    let att_id = Uuid::new_v4().to_string();
    let chunk0 = vec![0xABu8; 512 * 1024];
    let chunk1 = vec![0xCDu8; 100];
    let h0 = Sha256::digest(&chunk0).to_vec();
    let h1 = Sha256::digest(&chunk1).to_vec();

    let init_path = format!("/collections/{col_id}/attachments/init");
    let init_req = AttachmentInitRequest {
        attachment_id: att_id.clone(),
        item_id: Uuid::new_v4().to_string(),
        epoch: 2,
        epoch_key_fingerprint: fp_e2.clone(),
        wrapped_attachment_key: b"wrapped-att-key".to_vec(),
        encrypted_metadata: b"enc-meta".to_vec(),
        total_bytes: (chunk0.len() + chunk1.len()) as u64,
        total_chunks: 2,
    };
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url(&init_path),
        &init_path,
        &alice_dev,
        &alice_key,
        now_secs() + 23,
        init_req.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let init_resp = AttachmentInitResponse::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(init_resp.chunk_size, 512 * 1024);

    // Viewer rejected on attachment init
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url(&init_path),
        &init_path,
        &carol_dev,
        &carol_key,
        now_secs() + 24,
        AttachmentInitRequest {
            attachment_id: Uuid::new_v4().to_string(),
            ..init_req.clone()
        }
        .encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Upload chunk 0
    let c0_path = format!("/collections/{col_id}/attachments/{att_id}/chunks/0");
    let resp = signed_send(
        &client,
        reqwest::Method::PUT,
        &server.url(&c0_path),
        &c0_path,
        &alice_dev,
        &alice_key,
        now_secs() + 25,
        AttachmentChunkUploadRequest {
            ciphertext: chunk0.clone(),
            sha256: h0.clone(),
        }
        .encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let c0_resp = AttachmentChunkResponse::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(c0_resp.chunk_index, 0);

    // Idempotent retry with identical hash -> 200 OK
    let resp = signed_send(
        &client,
        reqwest::Method::PUT,
        &server.url(&c0_path),
        &c0_path,
        &alice_dev,
        &alice_key,
        now_secs() + 26,
        AttachmentChunkUploadRequest {
            ciphertext: chunk0.clone(),
            sha256: h0.clone(),
        }
        .encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Conflicting retry with different ciphertext/hash -> 409 Conflict
    let mut bad_chunk0 = chunk0.clone();
    bad_chunk0[0] ^= 0xFF;
    let bad_h0 = Sha256::digest(&bad_chunk0).to_vec();
    let resp = signed_send(
        &client,
        reqwest::Method::PUT,
        &server.url(&c0_path),
        &c0_path,
        &alice_dev,
        &alice_key,
        now_secs() + 27,
        AttachmentChunkUploadRequest {
            ciphertext: bad_chunk0,
            sha256: bad_h0,
        }
        .encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);

    // Status shows only chunk 0 committed
    let status_path = format!("/collections/{col_id}/attachments/{att_id}/status");
    let resp = signed_send(
        &client,
        reqwest::Method::GET,
        &server.url(&status_path),
        &status_path,
        &alice_dev,
        &alice_key,
        now_secs() + 28,
        vec![],
    )
    .send()
    .await
    .unwrap();
    let st = AttachmentStatusResponse::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(st.committed_indices, vec![0]);

    // Upload chunk 1 and complete
    let c1_path = format!("/collections/{col_id}/attachments/{att_id}/chunks/1");
    let resp = signed_send(
        &client,
        reqwest::Method::PUT,
        &server.url(&c1_path),
        &c1_path,
        &alice_dev,
        &alice_key,
        now_secs() + 29,
        AttachmentChunkUploadRequest {
            ciphertext: chunk1.clone(),
            sha256: h1,
        }
        .encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let complete_path = format!("/collections/{col_id}/attachments/{att_id}/complete");
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url(&complete_path),
        &complete_path,
        &alice_dev,
        &alice_key,
        now_secs() + 30,
        vec![],
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Viewer can lazy-download chunk 1
    let resp = signed_send(
        &client,
        reqwest::Method::GET,
        &server.url(&c1_path),
        &c1_path,
        &carol_dev,
        &carol_key,
        now_secs() + 31,
        vec![],
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.bytes().await.unwrap().as_ref(), chunk1.as_slice());

    // 9. Revocation rotation record persisted & fetchable via GET /identities/{id}/revocation-rotations
    let new_rev_sk = HybridSigningKey::generate();
    let new_rev_pk_hex = hex::encode(new_rev_sk.verifying_key().as_bytes());
    let new_salt_hex = hex::encode([0x42u8; 32]);
    let rot_ts = now_secs().to_string();
    let rot_canonical = format!(
        "REV_KEY_ROT|{}|1|2|{}|{}|{}|revocation_key|{}",
        alice_id,
        hex::encode(alice_key.verifying_key().as_bytes()),
        new_rev_pk_hex,
        new_salt_hex,
        rot_ts
    );
    let rot_req = RotateRevocationKeyRequest {
        user_id: alice_id.clone(),
        old_epoch: 1,
        new_epoch: 2,
        new_revocation_authority_pk: new_rev_pk_hex,
        new_rev_salt_hex: new_salt_hex,
        signer_type: "revocation_key".to_string(),
        timestamp: rot_ts,
        signature: hex::encode(alice_key.sign(rot_canonical.as_bytes()).as_bytes()),
    };
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url("/identities/rotate-revocation-key"),
        "/identities/rotate-revocation-key",
        &alice_dev,
        &alice_key,
        now_secs() + 32,
        rot_req.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let rot_list_path = format!("/identities/{alice_id}/revocation-rotations");
    let resp = signed_send(
        &client,
        reqwest::Method::GET,
        &server.url(&format!("{rot_list_path}?after_epoch=1")),
        &rot_list_path,
        &bob_dev,
        &bob_key,
        now_secs() + 33,
        vec![],
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rot_list = RevocationRotationsList::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(rot_list.rotations.len(), 1);
    assert_eq!(rot_list.rotations[0].old_epoch, 1);
    assert_eq!(rot_list.rotations[0].new_epoch, 2);

    // 10. Tombstone deletes collection + prevents recreation
    let tomb_path = format!("/collections/{col_id}/tombstone");
    let tomb = build_tombstone(
        &col_id,
        &alice_id,
        &alice_dev,
        b"deleted-by-owner",
        "2026-12-25T12:05:00Z",
        &alice_key,
    );
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url(&tomb_path),
        &tomb_path,
        &alice_dev,
        &alice_key,
        now_secs() + 34,
        tomb.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // Recreating tombstoned collection_id must fail (409 Conflict)
    let recreate = build_create_req(&col_id, &alice_id, &alice_dev, &alice_key);
    let resp = signed_send(
        &client,
        reqwest::Method::POST,
        &server.url("/collections"),
        "/collections",
        &alice_dev,
        &alice_key,
        now_secs() + 35,
        recreate.encode_to_vec(),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(resp.status(), StatusCode::CONFLICT);
}

#[test]
fn test_attachments_db_incremental_vacuum_and_wipe_ack_blob() {
    let dir = tempfile::TempDir::new().unwrap();
    let main_db = Db::open(dir.path().join("relay.db")).unwrap();
    let att_db = AttachmentsDb::open(dir.path().join("relay_attachments.db"), 4).unwrap();
    assert_eq!(att_db.auto_vacuum_mode().unwrap(), 2); // INCREMENTAL

    // Verify wipe_ack_blob column survives clean v3 DDL cut
    main_db
        .create_identity_with_primary_device("alice_va", "Alice", b"pk_a")
        .unwrap();
    let identity = main_db
        .get_identity_record_by_username("alice_va")
        .unwrap()
        .unwrap();
    let devices = main_db.get_devices_by_identity(&identity.id).unwrap();
    let did = &devices[0].id;
    assert!(
        main_db
            .revoke_device_with_mailbox(&identity.id, did, b"wipe-cmd", None)
            .unwrap()
    );
    assert!(
        main_db
            .record_wipe_ack(did, &identity.id, b"signed-wipe-ack-blob")
            .unwrap()
    );

    // Insert & delete chunk rows, verify incremental vacuum shrinks freelist
    let payload = vec![0xEEu8; 256 * 1024];
    let hash = Sha256::digest(&payload);
    for i in 0..4u32 {
        att_db
            .put_chunk("att-1", "col-1", i, &payload, hash.as_slice())
            .unwrap();
    }
    let deleted = att_db.delete_collection_chunks("col-1").unwrap();
    assert_eq!(deleted, 4);
    let freelist_before = att_db.freelist_count().unwrap();
    assert!(freelist_before > 0);
    let freelist_after = att_db.force_incremental_vacuum(freelist_before).unwrap();
    assert!(freelist_after < freelist_before);
}

#[tokio::test]
async fn test_collection_snapshot_route_is_rate_limited() {
    let server = TestServer::spawn().await;
    let client = Client::new();
    let diff = server.config.auth.registration_difficulty;

    let (_id, dev_id, _pk, alice_key) =
        register_user(&client, &server.url("/register"), "alice_rl", diff).await;
    let col_id = Uuid::new_v4().to_string();
    let snap_path = format!("/collections/{col_id}/snapshot");

    let mut saw_429 = false;
    for i in 0..25u64 {
        let ts = now_secs() + i;
        let sig = generate_signature(&*alice_key.to_seed_bytes(), "GET", &snap_path, ts, &[]);
        let resp = client
            .get(server.url(&snap_path))
            .header("X-Device-Id", &dev_id)
            .header("X-Timestamp", ts.to_string())
            .header("X-Signature", sig)
            .send()
            .await
            .unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
    }
    assert!(
        saw_429,
        "Expected /collections/{{id}}/snapshot to enforce GovernorLayer rate limiting (429)"
    );
}
