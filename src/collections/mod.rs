use crate::{
    Error, Result, models::user::CollectionSnapshotRecord, proto::Protobuf, server::AppState,
};
use axum::{
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
};
use indidus_relay_proto::signaling::{
    AcceptCollectionInviteRequest, CollectionEpochSnapshot, CollectionInviteRequest,
    CollectionInviteResponse, CollectionInvitesList, CollectionMemberResponse,
    CollectionMembersList,
};
use prost::Message;
use std::sync::Arc;

pub async fn invite_to_collection(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Result<impl IntoResponse> {
    let inviter_id =
        crate::auth::authenticate_identity(&state, &headers, method.as_str(), uri.path(), &body)
            .await?;

    let payload =
        CollectionInviteRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;

    let c_id = payload.collection_id.clone();
    let i_id = inviter_id.clone();
    let i_user = payload.invitee_username.clone();
    let role = payload.role.clone();
    let ticket_blob = payload.invite_ticket_blob.clone();
    let invite_id = state
        .db_call(move |db| {
            db.create_collection_invite(&c_id, &i_id, &i_user, &role, &ticket_blob)
        })
        .await
        .map_err(|e| Error::Auth(e.to_string()))?;

    Ok((StatusCode::CREATED, invite_id))
}

pub async fn list_collection_invites(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
) -> Result<impl IntoResponse> {
    let identity_id =
        crate::auth::authenticate_identity(&state, &headers, method.as_str(), uri.path(), &[])
            .await?;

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
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(invite_id): Path<String>,
    body: Bytes,
) -> Result<impl IntoResponse> {
    let identity_id =
        crate::auth::authenticate_identity(&state, &headers, method.as_str(), uri.path(), &body)
            .await?;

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
        .db_call(move |db| db.respond_to_collection_invite(&inv_id, &id, "accepted", &acceptance_blob))
        .await
        .map_err(|e| Error::BadRequest(e.to_string()))?;

    Ok(StatusCode::OK)
}

pub async fn list_collection_members(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(collection_id): Path<String>,
) -> Result<impl IntoResponse> {
    let identity_id =
        crate::auth::authenticate_identity(&state, &headers, method.as_str(), uri.path(), &[])
            .await?;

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
            role: m.role,
            joined_at: m.joined_at,
        })
        .collect();

    Ok(Protobuf(CollectionMembersList { members: entries }))
}

pub async fn put_collection_snapshot(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(collection_id): Path<String>,
    body: Bytes,
) -> Result<impl IntoResponse> {
    let identity_id =
        crate::auth::authenticate_identity(&state, &headers, method.as_str(), uri.path(), &body)
            .await?;

    let payload =
        CollectionEpochSnapshot::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;
    if payload.collection_id != collection_id {
        return Err(Error::BadRequest(
            "Collection ID in path does not match snapshot payload".to_string(),
        ));
    }
    if payload.epoch == 0 {
        return Err(Error::BadRequest(
            "Snapshot epoch must be >= 1".to_string(),
        ));
    }

    // Validate PQC signature format up-front at the relay edge
    crypto::HybridVerifyingKey::from_bytes(&payload.signer_verifying_key)
        .map_err(|e| Error::BadRequest(format!("Invalid signer PQ verifying key: {e}")))?;
    crypto::HybridSignature::from_bytes(&payload.signature)
        .map_err(|e| Error::BadRequest(format!("Invalid PQ snapshot signature: {e}")))?;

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
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(collection_id): Path<String>,
) -> Result<impl IntoResponse> {
    let identity_id =
        crate::auth::authenticate_identity(&state, &headers, method.as_str(), uri.path(), &[])
            .await?;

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
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(collection_id): Path<String>,
) -> Result<impl IntoResponse> {
    let identity_id =
        crate::auth::authenticate_identity(&state, &headers, method.as_str(), uri.path(), &[])
            .await?;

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
