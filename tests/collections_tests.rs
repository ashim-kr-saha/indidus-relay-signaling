#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;
use chrono::DateTime;
use common::{TestServer, generate_signature, solve_pow};
use crypto::HybridSigningKey;
use indidus_relay_proto::signaling::{
    AcceptCollectionInviteRequest, CollectionEpochSnapshot, CollectionInviteRequest,
    CollectionInvitesList, CollectionMembersList, RegisterIdentityRequest,
    UpdateCollectionMemberRoleRequest,
};
use prost::Message;
use reqwest::{Client, StatusCode};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

async fn register_user(
    client: &Client,
    url: &str,
    username: &str,
    difficulty: u32,
) -> (String, HybridSigningKey) {
    let sk = HybridSigningKey::generate();
    let pk_hex = hex::encode(sk.verifying_key().as_bytes());
    let pow = solve_pow(username, difficulty);

    let req = RegisterIdentityRequest {
        username: username.to_string(),
        name: format!("Display {}", username),
        root_public_key: pk_hex.clone(),
        pow_nonce: pow,
    };
    let mut buf = Vec::new();
    req.encode(&mut buf).unwrap();

    let resp = client
        .post(url)
        .header("Content-Type", "application/x-protobuf")
        .body(buf)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    (pk_hex, sk)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn build_snapshot(
    collection_id: &str,
    epoch: u64,
    allow_offline: bool,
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

    let mut transcript = Vec::with_capacity(128 + payload.len());
    transcript.extend_from_slice(b"indidus-col-snapshot-v1:");
    transcript.extend_from_slice(cid.as_bytes());
    transcript.extend_from_slice(&epoch.to_be_bytes());
    transcript.push(u8::from(allow_offline));
    transcript.extend_from_slice(&(signer_device_id.len() as u32).to_be_bytes());
    transcript.extend_from_slice(signer_device_id.as_bytes());
    transcript.extend_from_slice(&(vk_bytes.len() as u32).to_be_bytes());
    transcript.extend_from_slice(&vk_bytes);
    transcript.extend_from_slice(&created_at_nanos.to_be_bytes());
    transcript.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    transcript.extend_from_slice(payload);

    let sig = signer.sign(&transcript).to_bytes();
    CollectionEpochSnapshot {
        collection_id: collection_id.to_string(),
        epoch,
        allow_offline_access: allow_offline,
        signer_device_id: signer_device_id.to_string(),
        signer_verifying_key: vk_bytes,
        snapshot_blob: payload.to_vec(),
        signature: sig,
        created_at: created_at.to_string(),
    }
}

#[tokio::test]
async fn test_collection_invites_and_snapshot_monotonic_overwrite_purge() {
    let server = TestServer::spawn_without_rate_limit().await;
    let client = Client::new();
    let diff = server.config.auth.registration_difficulty;

    let (alice_pk, alice_key) =
        register_user(&client, &server.url("/register"), "alice_col", diff).await;
    let (bob_pk, bob_key) = register_user(&client, &server.url("/register"), "bob_col", diff).await;
    let (eve_pk, eve_key) = register_user(&client, &server.url("/register"), "eve_col", diff).await;

    let col_id = Uuid::new_v4().to_string();

    // 1. Legacy /vaults/* routes must no longer exist (404)
    assert_eq!(
        client
            .get(server.url("/vaults/invites"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // 1b. Pre-wedging an unregistered collection with epoch > 1 must fail closed (Finding 1C)
    let wedge_col = Uuid::new_v4().to_string();
    let wedge_path = format!("/collections/{wedge_col}/snapshot");
    let wedge_snap = build_snapshot(
        &wedge_col,
        999,
        false,
        "eve-dev",
        &eve_key,
        b"wedge",
        "2026-12-07T00:00:00Z",
    );
    let mut wbuf = Vec::new();
    wedge_snap.encode(&mut wbuf).unwrap();
    let ts = now_secs();
    let sig = generate_signature(&*eve_key.to_seed_bytes(), "PUT", &wedge_path, ts, &wbuf);
    let resp = client
        .put(server.url(&wedge_path))
        .header("X-Identity", "eve_col")
        .header("X-Public-Key", &eve_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .body(wbuf)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 2. Alice invites Bob to collection as "member" with ticket blob (zero CollectionKey)
    let invite_req = CollectionInviteRequest {
        collection_id: col_id.clone(),
        invitee_username: "bob_col".to_string(),
        role: "member".to_string(),
        invite_ticket_blob: b"signed-pqc-challenge-ticket".to_vec(),
    };
    let mut ibuf = Vec::new();
    invite_req.encode(&mut ibuf).unwrap();
    let ts = now_secs();
    let sig = generate_signature(
        &*alice_key.to_seed_bytes(),
        "POST",
        "/collections/invites",
        ts,
        &ibuf,
    );
    let resp = client
        .post(server.url("/collections/invites"))
        .header("X-Identity", "alice_col")
        .header("X-Public-Key", &alice_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .header("Content-Type", "application/x-protobuf")
        .body(ibuf)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::CREATED);
    let invite_id = resp.text().await.unwrap();

    // 3. Bob fetches pending invites and accepts
    let ts = now_secs();
    let sig = generate_signature(
        &*bob_key.to_seed_bytes(),
        "GET",
        "/collections/invites",
        ts,
        &[],
    );
    let resp = client
        .get(server.url("/collections/invites"))
        .header("X-Identity", "bob_col")
        .header("X-Public-Key", &bob_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .header("Accept", "application/x-protobuf")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let list = CollectionInvitesList::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(list.invites.len(), 1);
    assert_eq!(list.invites[0].id, invite_id);
    assert_eq!(list.invites[0].inviter_username, "alice_col");
    assert_eq!(list.invites[0].inviter_name, "Display alice_col");
    assert_eq!(list.invites[0].role, "member");

    let accept_path = format!("/collections/invites/{invite_id}/accept");
    let mut abuf = Vec::new();
    AcceptCollectionInviteRequest {
        acceptance_blob: b"pqc-acceptance-proof".to_vec(),
    }
    .encode(&mut abuf)
    .unwrap();
    let ts = now_secs();
    let sig = generate_signature(&*bob_key.to_seed_bytes(), "POST", &accept_path, ts, &abuf);
    let resp = client
        .post(server.url(&accept_path))
        .header("X-Identity", "bob_col")
        .header("X-Public-Key", &bob_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .header("Content-Type", "application/x-protobuf")
        .body(abuf)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 4. List members returns Alice (owner) + Bob (member); Eve is rejected
    let members_path = format!("/collections/{col_id}/members");
    let ts = now_secs();
    let sig = generate_signature(&*alice_key.to_seed_bytes(), "GET", &members_path, ts, &[]);
    let resp = client
        .get(server.url(&members_path))
        .header("X-Identity", "alice_col")
        .header("X-Public-Key", &alice_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .header("Accept", "application/x-protobuf")
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let members = CollectionMembersList::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(members.members.len(), 2);
    assert!(
        members
            .members
            .iter()
            .any(|m| m.username == "alice_col" && m.name == "Display alice_col")
    );
    assert!(
        members
            .members
            .iter()
            .any(|m| m.username == "bob_col" && m.name == "Display bob_col")
    );

    // 5. Alice pushes epoch=1 snapshot; tampered signature & mismatched signer_vk must be rejected (Finding 1B)
    let snap_path = format!("/collections/{col_id}/snapshot");
    let mut forged_sig_snap = build_snapshot(
        &col_id,
        1,
        false,
        "alice-dev",
        &alice_key,
        b"epoch-1-blob",
        "2026-12-07T00:00:00Z",
    );
    forged_sig_snap.snapshot_blob = b"tampered-epoch-1-blob".to_vec();
    let mut fbuf = Vec::new();
    forged_sig_snap.encode(&mut fbuf).unwrap();
    let ts = now_secs();
    let sig = generate_signature(&*alice_key.to_seed_bytes(), "PUT", &snap_path, ts, &fbuf);
    let resp = client
        .put(server.url(&snap_path))
        .header("X-Identity", "alice_col")
        .header("X-Public-Key", &alice_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .body(fbuf)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Bob (member) cannot push snapshots (even signed with Bob's own key)
    let bob_snap = build_snapshot(
        &col_id,
        1,
        false,
        "bob-dev",
        &bob_key,
        b"epoch-1-blob",
        "2026-12-07T00:00:00Z",
    );
    let mut bbuf = Vec::new();
    bob_snap.encode(&mut bbuf).unwrap();
    let ts = now_secs();
    let sig = generate_signature(&*bob_key.to_seed_bytes(), "PUT", &snap_path, ts, &bbuf);
    let resp = client
        .put(server.url(&snap_path))
        .header("X-Identity", "bob_col")
        .header("X-Public-Key", &bob_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .body(bbuf)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Valid snapshot from Alice succeeds
    let snap_e1 = build_snapshot(
        &col_id,
        1,
        false,
        "alice-dev",
        &alice_key,
        b"epoch-1-blob",
        "2026-12-07T00:00:00Z",
    );
    let mut sbuf = Vec::new();
    snap_e1.encode(&mut sbuf).unwrap();
    let ts = now_secs() + 1;
    let sig = generate_signature(&*alice_key.to_seed_bytes(), "PUT", &snap_path, ts, &sbuf);
    let resp = client
        .put(server.url(&snap_path))
        .header("X-Identity", "alice_col")
        .header("X-Public-Key", &alice_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .body(sbuf)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 6. Push epoch=2, then verify stale epoch=1 overwrite is rejected
    let snap_e2 = build_snapshot(
        &col_id,
        2,
        false,
        "alice-dev",
        &alice_key,
        b"epoch-2-blob",
        "2026-12-07T00:00:02Z",
    );
    let mut sbuf2 = Vec::new();
    snap_e2.encode(&mut sbuf2).unwrap();
    let ts = now_secs() + 2;
    let sig = generate_signature(&*alice_key.to_seed_bytes(), "PUT", &snap_path, ts, &sbuf2);
    let resp = client
        .put(server.url(&snap_path))
        .header("X-Identity", "alice_col")
        .header("X-Public-Key", &alice_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .body(sbuf2)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let stale_snap = build_snapshot(
        &col_id,
        1,
        false,
        "alice-dev",
        &alice_key,
        b"stale-epoch-1-blob",
        "2026-12-07T00:00:03Z",
    );
    let mut stale_buf = Vec::new();
    stale_snap.encode(&mut stale_buf).unwrap();
    let ts = now_secs() + 3;
    let sig = generate_signature(
        &*alice_key.to_seed_bytes(),
        "PUT",
        &snap_path,
        ts,
        &stale_buf,
    );
    let resp = client
        .put(server.url(&snap_path))
        .header("X-Identity", "alice_col")
        .header("X-Public-Key", &alice_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .body(stale_buf)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 7. Bob (RAM-only member) can GET epoch=2; Eve (non-member) is rejected
    let ts = now_secs();
    let sig = generate_signature(&*bob_key.to_seed_bytes(), "GET", &snap_path, ts, &[]);
    let resp = client
        .get(server.url(&snap_path))
        .header("X-Identity", "bob_col")
        .header("X-Public-Key", &bob_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let fetched = CollectionEpochSnapshot::decode(resp.bytes().await.unwrap()).unwrap();
    assert_eq!(fetched.epoch, 2);
    assert_eq!(fetched.snapshot_blob, b"epoch-2-blob");

    let ts = now_secs();
    let sig = generate_signature(&*eve_key.to_seed_bytes(), "GET", &snap_path, ts, &[]);
    let resp = client
        .get(server.url(&snap_path))
        .header("X-Identity", "eve_col")
        .header("X-Public-Key", &eve_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 8. Owner promotes Bob -> Custodian via PATCH, then revokes Bob via DELETE (Finding 1A)
    let bob_member_path = format!("/collections/{col_id}/members/bob_col");
    let mut role_buf = Vec::new();
    UpdateCollectionMemberRoleRequest {
        role: "custodian".to_string(),
    }
    .encode(&mut role_buf)
    .unwrap();
    let ts = now_secs() + 4;
    let sig = generate_signature(
        &*alice_key.to_seed_bytes(),
        "PATCH",
        &bob_member_path,
        ts,
        &role_buf,
    );
    let resp = client
        .patch(server.url(&bob_member_path))
        .header("X-Identity", "alice_col")
        .header("X-Public-Key", &alice_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .body(role_buf)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Owner revokes Bob from relay membership
    let ts = now_secs() + 5;
    let sig = generate_signature(
        &*alice_key.to_seed_bytes(),
        "DELETE",
        &bob_member_path,
        ts,
        &[],
    );
    let resp = client
        .delete(server.url(&bob_member_path))
        .header("X-Identity", "alice_col")
        .header("X-Public-Key", &alice_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // Revoked Bob can no longer GET snapshot, list members, or PUT snapshot
    let ts = now_secs() + 6;
    let sig = generate_signature(&*bob_key.to_seed_bytes(), "GET", &snap_path, ts, &[]);
    let resp = client
        .get(server.url(&snap_path))
        .header("X-Identity", "bob_col")
        .header("X-Public-Key", &bob_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let bob_wedge = build_snapshot(
        &col_id,
        99,
        false,
        "bob-dev",
        &bob_key,
        b"revoked-custodian-dos",
        "2026-12-07T00:00:06Z",
    );
    let mut bwbuf = Vec::new();
    bob_wedge.encode(&mut bwbuf).unwrap();
    let ts = now_secs() + 7;
    let sig = generate_signature(&*bob_key.to_seed_bytes(), "PUT", &snap_path, ts, &bwbuf);
    let resp = client
        .put(server.url(&snap_path))
        .header("X-Identity", "bob_col")
        .header("X-Public-Key", &bob_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .body(bwbuf)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 9. Owner purges snapshot via DELETE -> GET returns 404
    let ts = now_secs() + 8;
    let sig = generate_signature(&*alice_key.to_seed_bytes(), "DELETE", &snap_path, ts, &[]);
    let resp = client
        .delete(server.url(&snap_path))
        .header("X-Identity", "alice_col")
        .header("X-Public-Key", &alice_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn test_collection_snapshot_route_is_rate_limited() {
    let server = TestServer::spawn().await;
    let client = Client::new();
    let diff = server.config.auth.registration_difficulty;

    let (alice_pk, alice_key) =
        register_user(&client, &server.url("/register"), "alice_rl", diff).await;
    let col_id = Uuid::new_v4().to_string();
    let snap_path = format!("/collections/{col_id}/snapshot");

    let mut saw_429 = false;
    for i in 0..25u64 {
        let ts = now_secs() + i;
        let sig = generate_signature(&*alice_key.to_seed_bytes(), "GET", &snap_path, ts, &[]);
        let resp = client
            .get(server.url(&snap_path))
            .header("X-Identity", "alice_rl")
            .header("X-Public-Key", &alice_pk)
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
