use crate::{
    Error, Result,
    models::user::CollectionSnapshotRecord,
    proto::Protobuf,
    server::{AppState, TlsVerifiedClientCert},
};
use axum::{
    Extension,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
};
use chrono::DateTime;
use indidus_relay_proto::signaling::{
    AcceptCollectionInviteRequest, CollectionEpochSnapshot, CollectionInviteRequest,
    CollectionInviteResponse, CollectionInvitesList, CollectionMemberResponse,
    CollectionMembersList, UpdateCollectionMemberRoleRequest,
};
use prost::Message;
use std::sync::Arc;
use uuid::Uuid;

const COLLECTION_SNAPSHOT_SIG_DOMAIN: &[u8] = b"indidus-col-snapshot-v1:";
const MAX_COLLECTION_SNAPSHOT_BYTES: usize = 5 * 1024 * 1024; // 5 MiB cap per collection snapshot

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn build_epoch_snapshot_transcript(
    collection_id: &Uuid,
    epoch: u64,
    allow_offline_access: bool,
    signer_device_id: &str,
    signer_vk: &[u8],
    created_at_nanos: i128,
    snapshot_blob: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128 + snapshot_blob.len());
    msg.extend_from_slice(COLLECTION_SNAPSHOT_SIG_DOMAIN);
    msg.extend_from_slice(collection_id.as_bytes());
    msg.extend_from_slice(&epoch.to_be_bytes());
    msg.push(u8::from(allow_offline_access));
    push_len_prefixed(&mut msg, signer_device_id.as_bytes());
    push_len_prefixed(&mut msg, signer_vk);
    msg.extend_from_slice(&created_at_nanos.to_be_bytes());
    push_len_prefixed(&mut msg, snapshot_blob);
    msg
}

pub async fn invite_to_collection(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Result<impl IntoResponse> {
    let auth = crate::auth::authenticate_device(
        &state,
        &client_cert,
        &headers,
        method.as_str(),
        uri.path(),
        &body,
        false,
    )
    .await?;
    let inviter_id = auth.identity_id;

    let payload =
        CollectionInviteRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;

    let c_id = payload.collection_id.clone();
    let i_id = inviter_id.clone();
    let i_user = payload.invitee_username.clone();
    let role = payload.role.clone();
    let ticket_blob = payload.invite_ticket_blob.clone();
    let invite_id = state
        .db_call(move |db| db.create_collection_invite(&c_id, &i_id, &i_user, &role, &ticket_blob))
        .await
        .map_err(|e| Error::Auth(e.to_string()))?;

    Ok((StatusCode::CREATED, invite_id))
}

pub async fn list_collection_invites(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
) -> Result<impl IntoResponse> {
    let auth = crate::auth::authenticate_device(
        &state,
        &client_cert,
        &headers,
        method.as_str(),
        uri.path(),
        &[],
        false,
    )
    .await?;
    let identity_id = auth.identity_id;

    let id = identity_id.clone();
    let invites = state
        .db_call(move |db| db.get_pending_collection_invites(&id))
        .await?;

    let entries = invites
        .into_iter()
        .map(|i| CollectionInviteResponse {
            id: i.id,
            collection_id: i.collection_id,
            inviter_username: i.inviter_username,
            inviter_name: i.inviter_name,
            status: i.status,
            created_at: i.created_at,
            role: i.role,
            invite_ticket_blob: i.invite_ticket_blob,
            acceptance_blob: i.acceptance_blob,
        })
        .collect();

    Ok(Protobuf(CollectionInvitesList { invites: entries }))
}

pub async fn accept_collection_invite(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(invite_id): Path<String>,
    body: Bytes,
) -> Result<impl IntoResponse> {
    let auth = crate::auth::authenticate_device(
        &state,
        &client_cert,
        &headers,
        method.as_str(),
        uri.path(),
        &body,
        false,
    )
    .await?;
    let identity_id = auth.identity_id;

    let acceptance_blob = if body.is_empty() {
        Vec::new()
    } else {
        AcceptCollectionInviteRequest::decode(body)
            .map_err(|e| Error::BadRequest(e.to_string()))?
            .acceptance_blob
    };

    let inv_id = invite_id.clone();
    let id = identity_id.clone();
    state
        .db_call(move |db| {
            db.respond_to_collection_invite(&inv_id, &id, "accepted", &acceptance_blob)
        })
        .await
        .map_err(|e| Error::BadRequest(e.to_string()))?;

    Ok(StatusCode::OK)
}

pub async fn list_collection_members(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(collection_id): Path<String>,
) -> Result<impl IntoResponse> {
    let auth = crate::auth::authenticate_device(
        &state,
        &client_cert,
        &headers,
        method.as_str(),
        uri.path(),
        &[],
        false,
    )
    .await?;
    let identity_id = auth.identity_id;

    let c_id_check = collection_id.clone();
    let id_check = identity_id.clone();
    let is_member = state
        .db_call(move |db| db.is_collection_member(&c_id_check, &id_check))
        .await?;
    if !is_member {
        return Err(Error::Auth(
            "Not authorized to view members of this collection".to_string(),
        ));
    }

    let c_id = collection_id.clone();
    let members = state
        .db_call(move |db| db.get_collection_members(&c_id))
        .await?;

    let entries = members
        .into_iter()
        .map(|m| CollectionMemberResponse {
            user_id: m.user_id,
            username: m.username,
            name: m.name,
            role: m.role,
            joined_at: m.joined_at,
        })
        .collect();

    Ok(Protobuf(CollectionMembersList { members: entries }))
}

pub async fn remove_collection_member(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path((collection_id, target_member)): Path<(String, String)>,
) -> Result<impl IntoResponse> {
    let auth = crate::auth::authenticate_device(
        &state,
        &client_cert,
        &headers,
        method.as_str(),
        uri.path(),
        &[],
        false,
    )
    .await?;
    let caller_id = auth.identity_id;

    let removed = state
        .db_call(move |db| db.remove_collection_member(&collection_id, &caller_id, &target_member))
        .await
        .map_err(|e| Error::Auth(e.to_string()))?;

    if removed {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Ok(StatusCode::NOT_FOUND)
    }
}

pub async fn update_collection_member_role(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path((collection_id, target_member)): Path<(String, String)>,
    body: Bytes,
) -> Result<impl IntoResponse> {
    let auth = crate::auth::authenticate_device(
        &state,
        &client_cert,
        &headers,
        method.as_str(),
        uri.path(),
        &body,
        false,
    )
    .await?;
    let caller_id = auth.identity_id;

    let payload = UpdateCollectionMemberRoleRequest::decode(body)
        .map_err(|e| Error::BadRequest(e.to_string()))?;
    let role = payload.role;

    state
        .db_call(move |db| {
            db.update_collection_member_role(&collection_id, &caller_id, &target_member, &role)
        })
        .await
        .map_err(|e| Error::Auth(e.to_string()))?;

    Ok(StatusCode::OK)
}

pub async fn put_collection_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(collection_id): Path<String>,
    body: Bytes,
) -> Result<impl IntoResponse> {
    let auth = crate::auth::authenticate_device(
        &state,
        &client_cert,
        &headers,
        method.as_str(),
        uri.path(),
        &body,
        false,
    )
    .await?;
    let identity_id = auth.identity_id;

    let payload =
        CollectionEpochSnapshot::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;
    if payload.collection_id != collection_id {
        return Err(Error::BadRequest(
            "Collection ID in path does not match snapshot payload".to_string(),
        ));
    }
    if payload.epoch == 0 {
        return Err(Error::BadRequest("Snapshot epoch must be >= 1".to_string()));
    }
    if payload.snapshot_blob.len() > MAX_COLLECTION_SNAPSHOT_BYTES {
        return Err(Error::BadRequest(format!(
            "Snapshot exceeds maximum allowed size ({MAX_COLLECTION_SNAPSHOT_BYTES} bytes)"
        )));
    }

    let parsed_cid = Uuid::parse_str(&payload.collection_id)
        .map_err(|e| Error::BadRequest(format!("Invalid collection_id UUID: {e}")))?;
    let parsed_ts = DateTime::parse_from_rfc3339(&payload.created_at)
        .map_err(|e| Error::BadRequest(format!("Invalid RFC3339 created_at timestamp: {e}")))?;
    let created_at_nanos = i128::from(parsed_ts.timestamp()) * 1_000_000_000
        + i128::from(parsed_ts.timestamp_subsec_nanos());

    // Bind signer_verifying_key to the authenticated caller's registered identity/device keys
    let signer_vk_bytes = payload.signer_verifying_key.clone();
    let signer_owner = state
        .db_call(move |db| db.get_identity_by_public_key(&signer_vk_bytes))
        .await?;
    match signer_owner {
        Some(info) if info.id == identity_id => {}
        _ => {
            return Err(Error::Auth(
                "Snapshot signer_verifying_key does not belong to authenticated identity"
                    .to_string(),
            ));
        }
    }

    // Cryptographically verify hybrid Ed25519 + ML-DSA-87 signature over canonical transcript
    let signer_vk = crypto::HybridVerifyingKey::from_bytes(&payload.signer_verifying_key)
        .map_err(|e| Error::BadRequest(format!("Invalid signer PQ verifying key: {e}")))?;
    let sig = crypto::HybridSignature::from_bytes(&payload.signature)
        .map_err(|e| Error::BadRequest(format!("Invalid PQ snapshot signature: {e}")))?;
    let transcript = build_epoch_snapshot_transcript(
        &parsed_cid,
        payload.epoch,
        payload.allow_offline_access,
        &payload.signer_device_id,
        &payload.signer_verifying_key,
        created_at_nanos,
        &payload.snapshot_blob,
    );
    signer_vk.verify(&transcript, &sig).map_err(|e| {
        Error::Auth(format!(
            "Invalid PQC snapshot signature over canonical transcript: {e}"
        ))
    })?;

    let record = CollectionSnapshotRecord {
        collection_id: payload.collection_id,
        epoch: payload.epoch,
        allow_offline_access: payload.allow_offline_access,
        signer_device_id: payload.signer_device_id,
        signer_verifying_key: payload.signer_verifying_key,
        snapshot_blob: payload.snapshot_blob,
        signature: payload.signature,
        created_at: payload.created_at,
    };

    state
        .db_call(move |db| db.upsert_collection_snapshot(&identity_id, &record))
        .await
        .map_err(|e| Error::BadRequest(e.to_string()))?;

    Ok(StatusCode::OK)
}

pub async fn get_collection_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(collection_id): Path<String>,
) -> Result<impl IntoResponse> {
    let auth = crate::auth::authenticate_device(
        &state,
        &client_cert,
        &headers,
        method.as_str(),
        uri.path(),
        &[],
        false,
    )
    .await?;
    let identity_id = auth.identity_id;

    let row = state
        .db_call(move |db| db.get_collection_snapshot(&identity_id, &collection_id))
        .await
        .map_err(|e| Error::Auth(e.to_string()))?
        .ok_or(Error::NotFound)?;

    Ok(Protobuf(CollectionEpochSnapshot {
        collection_id: row.collection_id,
        epoch: row.epoch,
        allow_offline_access: row.allow_offline_access,
        signer_device_id: row.signer_device_id,
        signer_verifying_key: row.signer_verifying_key,
        snapshot_blob: row.snapshot_blob,
        signature: row.signature,
        created_at: row.created_at,
    }))
}

pub async fn delete_collection_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(collection_id): Path<String>,
) -> Result<impl IntoResponse> {
    let auth = crate::auth::authenticate_device(
        &state,
        &client_cert,
        &headers,
        method.as_str(),
        uri.path(),
        &[],
        false,
    )
    .await?;
    let identity_id = auth.identity_id;

    let deleted = state
        .db_call(move |db| db.delete_collection_snapshot(&identity_id, &collection_id))
        .await
        .map_err(|e| Error::Auth(e.to_string()))?;

    if deleted {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Ok(StatusCode::NOT_FOUND)
    }
}
