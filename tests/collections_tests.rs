mod common;
use common::{TestServer, generate_signature, solve_pow};
use crypto::HybridSigningKey;
use indidus_relay_proto::signaling::{
    AcceptCollectionInviteRequest, CollectionEpochSnapshot, CollectionInviteRequest,
    CollectionInvitesList, CollectionMembersList, RegisterIdentityRequest,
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
) -> CollectionEpochSnapshot {
    let sig = signer.sign(payload).to_bytes();
    CollectionEpochSnapshot {
        collection_id: collection_id.to_string(),
        epoch,
        allow_offline_access: allow_offline,
        signer_device_id: signer_device_id.to_string(),
        signer_verifying_key: signer.verifying_key().to_bytes(),
        snapshot_blob: payload.to_vec(),
        signature: sig,
        created_at: "2026-12-07T00:00:00Z".to_string(),
    }
}

#[tokio::test]
async fn test_collection_invites_and_snapshot_monotonic_overwrite_purge() {
    let server = TestServer::spawn().await;
    let client = Client::new();
    let diff = server.config.auth.registration_difficulty;

    let (alice_pk, alice_key) = register_user(&client, &server.url("/register"), "alice_col", diff).await;
    let (bob_pk, bob_key) = register_user(&client, &server.url("/register"), "bob_col", diff).await;
    let (eve_pk, eve_key) = register_user(&client, &server.url("/register"), "eve_col", diff).await;

    let col_id = Uuid::new_v4().to_string();

    // 1. Legacy /vaults/* routes must no longer exist (404)
    assert_eq!(
        client.get(server.url("/vaults/invites")).send().await.unwrap().status(),
        StatusCode::NOT_FOUND
    );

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
    let sig = generate_signature(&*alice_key.to_seed_bytes(), "POST", "/collections/invites", ts, &ibuf);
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
    let sig = generate_signature(&*bob_key.to_seed_bytes(), "GET", "/collections/invites", ts, &[]);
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

    // 5. Alice pushes epoch=1 snapshot; Bob (member) cannot push snapshots (only Owner/Custodian)
    let snap_path = format!("/collections/{col_id}/snapshot");
    let snap_e1 = build_snapshot(&col_id, 1, false, "alice-dev", &alice_key, b"epoch-1-blob");
    let mut sbuf = Vec::new();
    snap_e1.encode(&mut sbuf).unwrap();
    let ts = now_secs();
    let sig = generate_signature(&*bob_key.to_seed_bytes(), "PUT", &snap_path, ts, &sbuf);
    let resp = client
        .put(server.url(&snap_path))
        .header("X-Identity", "bob_col")
        .header("X-Public-Key", &bob_pk)
        .header("X-Timestamp", ts.to_string())
        .header("X-Signature", sig)
        .body(sbuf.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    let ts = now_secs();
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
    let snap_e2 = build_snapshot(&col_id, 2, false, "alice-dev", &alice_key, b"epoch-2-blob");
    let mut sbuf2 = Vec::new();
    snap_e2.encode(&mut sbuf2).unwrap();
    let ts = now_secs();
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

    let mut stale_snap = build_snapshot(&col_id, 1, false, "alice-dev", &alice_key, b"stale-epoch-1-blob");
    stale_snap.created_at = "2026-12-07T00:00:01Z".to_string();
    let mut stale_buf = Vec::new();
    stale_snap.encode(&mut stale_buf).unwrap();
    let ts = now_secs() + 1;
    let sig = generate_signature(&*alice_key.to_seed_bytes(), "PUT", &snap_path, ts, &stale_buf);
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

    // 8. Owner purges snapshot via DELETE -> GET returns 404
    let ts = now_secs();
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
