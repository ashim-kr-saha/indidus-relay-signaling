use crate::{
    Error, Result,
    db::RELAY_SCHEMA_VERSION,
    models::user::{
        CollectionKeyEnvelopeRecord, CollectionOpRecord, CollectionSnapshotRecord,
        CollectionTombstoneRecord,
    },
    proto::Protobuf,
    server::{AppState, TlsVerifiedClientCert},
};
use axum::{
    Extension,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
};
use chrono::DateTime;
use indidus_relay_proto::signaling::{
    AcceptCollectionInviteRequest, ApproveCollectionInviteRequest, AttachmentChunkResponse,
    AttachmentChunkUploadRequest, AttachmentInitRequest, AttachmentInitResponse,
    AttachmentStatusResponse, CollectionChangeKind, CollectionEpochSnapshot,
    CollectionInviteRequest, CollectionInviteResponse, CollectionInvitesList,
    CollectionKeyEnvelope, CollectionKeyEnvelopesList, CollectionMemberResponse,
    CollectionMembersList, CollectionOp, CollectionOpsBatch, CollectionOpsResponse,
    CollectionTombstone, CreateCollectionRequest, RelayCapabilitiesResponse,
    UpdateCollectionMemberRoleRequest,
};
use prost::Message;
use std::sync::Arc;
use uuid::Uuid;

const COLLECTION_CREATE_SIG_DOMAIN: &[u8] = b"indidus-col-create-v1:";
const COLLECTION_OP_SIG_DOMAIN: &[u8] = b"indidus-col-op-v1:";
const COLLECTION_SNAPSHOT_SIG_DOMAIN: &[u8] = b"indidus-col-snapshot-v2:";
const COLLECTION_TOMBSTONE_SIG_DOMAIN: &[u8] = b"indidus-col-tombstone-v1:";
const AEAD_OVERHEAD_BYTES: usize = 16;

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(bytes);
}

fn parse_rfc3339_nanos(raw: &str) -> Result<i128> {
    let parsed_ts = DateTime::parse_from_rfc3339(raw)
        .map_err(|e| Error::BadRequest(format!("Invalid RFC3339 timestamp: {e}")))?;
    Ok(i128::from(parsed_ts.timestamp()) * 1_000_000_000
        + i128::from(parsed_ts.timestamp_subsec_nanos()))
}

fn build_create_collection_transcript(
    collection_id: &Uuid,
    creator_identity_id: &str,
    creator_device_id: &str,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(96);
    msg.extend_from_slice(COLLECTION_CREATE_SIG_DOMAIN);
    msg.extend_from_slice(collection_id.as_bytes());
    push_len_prefixed(&mut msg, creator_identity_id.as_bytes());
    push_len_prefixed(&mut msg, creator_device_id.as_bytes());
    msg
}

fn build_op_transcript(
    collection_id: &Uuid,
    epoch: u64,
    op_id: &str,
    signer_identity_id: &str,
    signer_device_id: &str,
    epoch_key_fingerprint: &[u8],
    encrypted_op: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128 + encrypted_op.len());
    msg.extend_from_slice(COLLECTION_OP_SIG_DOMAIN);
    msg.extend_from_slice(collection_id.as_bytes());
    msg.extend_from_slice(&epoch.to_be_bytes());
    push_len_prefixed(&mut msg, op_id.as_bytes());
    push_len_prefixed(&mut msg, signer_identity_id.as_bytes());
    push_len_prefixed(&mut msg, signer_device_id.as_bytes());
    push_len_prefixed(&mut msg, epoch_key_fingerprint);
    push_len_prefixed(&mut msg, encrypted_op);
    msg
}

#[allow(clippy::too_many_arguments)]
fn build_epoch_snapshot_transcript(
    collection_id: &Uuid,
    epoch: u64,
    parent_epoch: u64,
    parent_through_seq: u64,
    rotation_generation: u64,
    epoch_key_fingerprint: &[u8],
    through_seq: u64,
    allow_offline_access: bool,
    rotation_pending: bool,
    signer_identity_id: &str,
    signer_device_id: &str,
    signer_vk: &[u8],
    created_at_nanos: i128,
    snapshot_blob: &[u8],
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(192 + snapshot_blob.len());
    msg.extend_from_slice(COLLECTION_SNAPSHOT_SIG_DOMAIN);
    msg.extend_from_slice(collection_id.as_bytes());
    msg.extend_from_slice(&epoch.to_be_bytes());
    msg.extend_from_slice(&parent_epoch.to_be_bytes());
    msg.extend_from_slice(&parent_through_seq.to_be_bytes());
    msg.extend_from_slice(&rotation_generation.to_be_bytes());
    push_len_prefixed(&mut msg, epoch_key_fingerprint);
    msg.extend_from_slice(&through_seq.to_be_bytes());
    msg.push(u8::from(allow_offline_access));
    msg.push(u8::from(rotation_pending));
    push_len_prefixed(&mut msg, signer_identity_id.as_bytes());
    push_len_prefixed(&mut msg, signer_device_id.as_bytes());
    push_len_prefixed(&mut msg, signer_vk);
    msg.extend_from_slice(&created_at_nanos.to_be_bytes());
    push_len_prefixed(&mut msg, snapshot_blob);
    msg
}

fn build_tombstone_transcript(
    collection_id: &Uuid,
    deleted_by_identity_id: &str,
    deleted_by_device_id: &str,
    tombstone_blob: &[u8],
    deleted_at: &str,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(128 + tombstone_blob.len());
    msg.extend_from_slice(COLLECTION_TOMBSTONE_SIG_DOMAIN);
    msg.extend_from_slice(collection_id.as_bytes());
    push_len_prefixed(&mut msg, deleted_by_identity_id.as_bytes());
    push_len_prefixed(&mut msg, deleted_by_device_id.as_bytes());
    push_len_prefixed(&mut msg, tombstone_blob);
    push_len_prefixed(&mut msg, deleted_at.as_bytes());
    msg
}

fn verify_active_signer_key(vk_bytes: &[u8], transcript: &[u8], sig_bytes: &[u8]) -> Result<()> {
    let vk = crypto::HybridVerifyingKey::from_bytes(vk_bytes)
        .map_err(|e| Error::BadRequest(format!("Invalid signer PQ verifying key: {e}")))?;
    let sig = crypto::HybridSignature::from_bytes(sig_bytes)
        .map_err(|e| Error::BadRequest(format!("Invalid PQ signature: {e}")))?;
    vk.verify(transcript, &sig).map_err(|e| {
        Error::Auth(format!(
            "Invalid PQC signature over canonical transcript: {e}"
        ))
    })
}

fn invite_to_proto(i: crate::models::user::CollectionInviteResponse) -> CollectionInviteResponse {
    CollectionInviteResponse {
        id: i.id,
        collection_id: i.collection_id,
        inviter_username: i.inviter_username,
        inviter_name: i.inviter_name,
        status: i.status,
        created_at: i.created_at,
        role: i.role,
        invite_ticket_blob: i.invite_ticket_blob,
        acceptance_blob: i.acceptance_blob,
        mode: i.mode,
        expires_at: i.expires_at,
        invitee_identity_id: i.invitee_identity_id,
        invitee_username: i.invitee_username,
        invitee_name: i.invitee_name,
    }
}

fn envelope_from_proto(e: CollectionKeyEnvelope) -> CollectionKeyEnvelopeRecord {
    CollectionKeyEnvelopeRecord {
        collection_id: e.collection_id,
        epoch: e.epoch,
        epoch_key_fingerprint: e.epoch_key_fingerprint,
        identity_id: e.identity_id,
        device_id: e.device_id,
        sender_device_id: e.sender_device_id,
        sender_verifying_key: e.sender_verifying_key,
        wrapped_collection_key: e.wrapped_collection_key,
        created_at: e.created_at,
    }
}

fn envelope_to_proto(e: CollectionKeyEnvelopeRecord) -> CollectionKeyEnvelope {
    CollectionKeyEnvelope {
        collection_id: e.collection_id,
        epoch: e.epoch,
        epoch_key_fingerprint: e.epoch_key_fingerprint,
        identity_id: e.identity_id,
        device_id: e.device_id,
        sender_device_id: e.sender_device_id,
        sender_verifying_key: e.sender_verifying_key,
        wrapped_collection_key: e.wrapped_collection_key,
        created_at: e.created_at,
    }
}

fn op_to_proto(o: CollectionOpRecord) -> CollectionOp {
    CollectionOp {
        collection_id: o.collection_id,
        epoch: o.epoch,
        seq: o.seq,
        op_id: o.op_id,
        signer_identity_id: o.signer_identity_id,
        signer_device_id: o.signer_device_id,
        epoch_key_fingerprint: o.epoch_key_fingerprint,
        encrypted_op: o.encrypted_op,
        signature: o.signature,
        created_at: o.created_at,
    }
}

/// Unauthenticated `GET /capabilities` so clients can check `schema_version` before sign-in.
pub async fn get_capabilities(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    Protobuf(RelayCapabilitiesResponse {
        schema_version: RELAY_SCHEMA_VERSION,
        max_attachment_bytes: state.config.relay.max_attachment_bytes as u64,
        max_collection_attachment_bytes: state.config.relay.max_collection_attachment_bytes as u64,
        attachment_chunk_bytes: state.config.relay.attachment_chunk_bytes as u64,
        max_snapshot_bytes: state.config.relay.max_snapshot_bytes as u64,
    })
}

/// `POST /collections` — Explicitly register a new collection (UUIDv4, rejects tombstoned IDs).
pub async fn create_collection(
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

    let payload =
        CreateCollectionRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;
    let parsed_cid = Uuid::parse_str(&payload.collection_id)
        .map_err(|e| Error::BadRequest(format!("Invalid collection_id UUID: {e}")))?;
    if parsed_cid.get_version() != Some(uuid::Version::Random) {
        return Err(Error::BadRequest(
            "collection_id must be a canonical UUIDv4".to_string(),
        ));
    }

    let did_lookup = auth.device_id.clone();
    let device = state
        .db_call(move |db| db.get_device_by_id(&did_lookup))
        .await?
        .ok_or_else(|| Error::Auth("Device not recognized".to_string()))?;
    let transcript =
        build_create_collection_transcript(&parsed_cid, &auth.identity_id, &auth.device_id);
    verify_active_signer_key(&device.public_key, &transcript, &payload.signature)?;

    let cid = parsed_cid.to_string();
    let iid = auth.identity_id;
    state
        .db_call_result(move |db| db.create_collection(&cid, &iid))
        .await?;

    Ok((StatusCode::CREATED, parsed_cid.to_string()))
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

    let payload =
        CollectionInviteRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;
    let c_id = payload.collection_id;
    let i_id = auth.identity_id;
    let i_user = if payload.invitee_username.trim().is_empty() {
        None
    } else {
        Some(payload.invitee_username)
    };
    let role = payload.role;
    let mode = payload.mode;
    let expires_at = payload.expires_at;
    let ticket_blob = payload.invite_ticket_blob;

    let created = state
        .db_call_result(move |db| {
            db.create_collection_invite(&crate::db::NewCollectionInvite {
                collection_id: &c_id,
                inviter_identity_id: &i_id,
                invitee_username: i_user.as_deref(),
                role: &role,
                mode: &mode,
                expires_at: expires_at.as_deref(),
                invite_ticket_blob: &ticket_blob,
            })
        })
        .await?;

    Ok((StatusCode::CREATED, created.id))
}

#[derive(serde::Deserialize, Default)]
pub struct ListInvitesQuery {
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub collection_id: Option<String>,
}

pub async fn list_collection_invites(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Query(query): Query<ListInvitesQuery>,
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

    let iid = auth.identity_id;
    let scope = query.scope;
    let cid = query.collection_id.filter(|s| !s.trim().is_empty());
    let invites = state
        .db_call_result(move |db| db.list_collection_invites(&iid, &scope, cid.as_deref()))
        .await?;

    Ok(Protobuf(CollectionInvitesList {
        invites: invites.into_iter().map(invite_to_proto).collect(),
    }))
}

pub async fn get_collection_invite(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(invite_id): Path<String>,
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

    let iid = auth.identity_id;
    let invite = state
        .db_call_result(move |db| db.get_collection_invite_by_id(&invite_id, &iid))
        .await?
        .ok_or(Error::NotFound)?;

    Ok(Protobuf(invite_to_proto(invite)))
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

    let acceptance_blob = if body.is_empty() {
        Vec::new()
    } else {
        AcceptCollectionInviteRequest::decode(body)
            .map_err(|e| Error::BadRequest(e.to_string()))?
            .acceptance_blob
    };

    let iid = auth.identity_id;
    let collection_id = state
        .db_call_result(move |db| db.accept_collection_invite(&invite_id, &iid, &acceptance_blob))
        .await?;

    crate::signaling::broadcast_collection_change(
        &state,
        &collection_id,
        0,
        0,
        0,
        CollectionChangeKind::Member,
    )
    .await;

    Ok(StatusCode::OK)
}

#[derive(serde::Serialize)]
struct InviteeDeviceEntry {
    device_id: String,
    verifying_key: String,
    kem_public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_proof: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    registration_timestamp: Option<String>,
}

#[derive(serde::Serialize)]
struct InviteeDevicesResponse {
    devices: Vec<InviteeDeviceEntry>,
}

/// `GET /collections/invites/{id}/invitee-devices`
/// Returns all active devices (signing + hybrid KEM public keys + revocation-authority
/// registration proof when available) for an `awaiting_approval` invite's invitee so
/// Owner/Admin can cryptographically verify each sibling device before wrapping keys.
pub async fn get_collection_invite_invitee_devices(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(invite_id): Path<String>,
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
    let devices = state
        .db_call_result(move |db| db.get_invitee_active_devices_for_invite(&invite_id, &caller_id))
        .await?;
    let entries = devices
        .into_iter()
        .map(
            |(device_id, pk, kem_pk, reg_proof, reg_ts)| InviteeDeviceEntry {
                device_id,
                verifying_key: hex::encode(pk),
                kem_public_key: hex::encode(kem_pk),
                registration_proof: reg_proof.map(hex::encode),
                registration_timestamp: reg_ts,
            },
        )
        .collect();
    Ok(axum::Json(InviteeDevicesResponse { devices: entries }))
}

pub async fn approve_collection_invite(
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

    let payload = if body.is_empty() {
        ApproveCollectionInviteRequest::default()
    } else {
        ApproveCollectionInviteRequest::decode(body)
            .map_err(|e| Error::BadRequest(e.to_string()))?
    };
    let envelopes: Vec<CollectionKeyEnvelopeRecord> = payload
        .envelopes
        .into_iter()
        .map(envelope_from_proto)
        .collect();

    let caller_id = auth.identity_id;
    let caller_dev = auth.device_id;
    let (collection_id, _invitee_id) = state
        .db_call_result(move |db| {
            db.approve_collection_invite(&invite_id, &caller_id, &caller_dev, &envelopes)
        })
        .await?;

    crate::signaling::broadcast_collection_change(
        &state,
        &collection_id,
        0,
        0,
        0,
        CollectionChangeKind::Member,
    )
    .await;

    Ok(StatusCode::OK)
}

pub async fn decline_collection_invite(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(invite_id): Path<String>,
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
    state
        .db_call_result(move |db| db.decline_collection_invite(&invite_id, &caller_id))
        .await?;
    Ok(StatusCode::OK)
}

pub async fn cancel_collection_invite(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(invite_id): Path<String>,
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
    let cancelled = state
        .db_call_result(move |db| db.cancel_collection_invite(&invite_id, &caller_id))
        .await?;
    if cancelled {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Ok(StatusCode::NOT_FOUND)
    }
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

    let c_id_check = collection_id.clone();
    let id_check = auth.identity_id;
    let is_member = state
        .db_call(move |db| db.is_collection_member(&c_id_check, &id_check))
        .await?;
    if !is_member {
        return Err(Error::Auth(
            "Not authorized to view members of this collection".to_string(),
        ));
    }

    let members = state
        .db_call(move |db| db.get_collection_members(&collection_id))
        .await?;

    let entries = members
        .into_iter()
        .map(|m| CollectionMemberResponse {
            identity_id: m.identity_id,
            username: m.username,
            name: m.name,
            role: m.role,
            status: m.status,
            revocation_authority_pk: m.revocation_authority_pk,
            recovery_authority_pk: m.recovery_authority_pk,
            sss_recovery_pk: m.sss_recovery_pk,
            revocation_epoch: m.revocation_epoch,
            joined_at: m.joined_at,
            updated_at: m.updated_at,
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

    let cid_notify = collection_id.clone();
    let removed = state
        .db_call_result(move |db| {
            db.remove_collection_member(&collection_id, &auth.identity_id, &target_member)
        })
        .await?;

    if removed {
        crate::signaling::broadcast_collection_change(
            &state,
            &cid_notify,
            0,
            0,
            0,
            CollectionChangeKind::RotationPending,
        )
        .await;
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

    let payload = UpdateCollectionMemberRoleRequest::decode(body)
        .map_err(|e| Error::BadRequest(e.to_string()))?;
    let cid_notify = collection_id.clone();
    let demoted_to_viewer = state
        .db_call_result(move |db| {
            db.update_collection_member_role(
                &collection_id,
                &auth.identity_id,
                &target_member,
                &payload.role,
            )
        })
        .await?;

    crate::signaling::broadcast_collection_change(
        &state,
        &cid_notify,
        0,
        0,
        0,
        if demoted_to_viewer {
            CollectionChangeKind::RotationPending
        } else {
            CollectionChangeKind::Member
        },
    )
    .await;

    Ok(StatusCode::OK)
}

pub async fn get_collection_envelopes(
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

    let rows = state
        .db_call_result(move |db| {
            db.get_collection_envelopes_for_device(
                &collection_id,
                &auth.identity_id,
                &auth.device_id,
            )
        })
        .await?;

    Ok(Protobuf(CollectionKeyEnvelopesList {
        envelopes: rows.into_iter().map(envelope_to_proto).collect(),
    }))
}

pub async fn put_collection_envelopes(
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

    let payload =
        CollectionKeyEnvelopesList::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;
    let records: Vec<CollectionKeyEnvelopeRecord> = payload
        .envelopes
        .into_iter()
        .map(envelope_from_proto)
        .collect();

    state
        .db_call_result(move |db| {
            db.put_collection_envelopes(
                &collection_id,
                &auth.identity_id,
                &auth.device_id,
                &records,
            )
        })
        .await?;

    Ok(StatusCode::OK)
}

pub async fn post_collection_ops(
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

    let batch = CollectionOpsBatch::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;
    if batch.ops.is_empty() {
        return Err(Error::BadRequest(
            "CollectionOpsBatch must contain at least one op".to_string(),
        ));
    }

    let did_lookup = auth.device_id.clone();
    let device = state
        .db_call(move |db| db.get_device_by_id(&did_lookup))
        .await?
        .ok_or_else(|| Error::Auth("Device not recognized".to_string()))?;

    let mut records = Vec::with_capacity(batch.ops.len());
    for op in batch.ops {
        if op.collection_id != collection_id {
            return Err(Error::BadRequest(
                "Op collection_id does not match URL path".to_string(),
            ));
        }
        let parsed_cid = Uuid::parse_str(&op.collection_id)
            .map_err(|e| Error::BadRequest(format!("Invalid collection_id UUID: {e}")))?;
        if op.signer_identity_id != auth.identity_id || op.signer_device_id != auth.device_id {
            return Err(Error::Auth(
                "Op signer identity/device does not match authenticated device session".to_string(),
            ));
        }
        let transcript = build_op_transcript(
            &parsed_cid,
            op.epoch,
            &op.op_id,
            &auth.identity_id,
            &auth.device_id,
            &op.epoch_key_fingerprint,
            &op.encrypted_op,
        );
        verify_active_signer_key(&device.public_key, &transcript, &op.signature)?;

        records.push(CollectionOpRecord {
            collection_id: op.collection_id,
            epoch: op.epoch,
            seq: 0,
            op_id: op.op_id,
            signer_identity_id: auth.identity_id.clone(),
            signer_device_id: auth.device_id.clone(),
            epoch_key_fingerprint: op.epoch_key_fingerprint,
            encrypted_op: op.encrypted_op,
            signature: op.signature,
            created_at: op.created_at,
        });
    }

    let cid_notify = collection_id.clone();
    let (stored, current_epoch, latest_seq) = state
        .db_call_result(move |db| {
            db.append_collection_ops_batch(
                &collection_id,
                &auth.identity_id,
                &auth.device_id,
                &records,
            )
        })
        .await?;

    crate::signaling::broadcast_collection_change(
        &state,
        &cid_notify,
        current_epoch,
        latest_seq,
        0,
        CollectionChangeKind::Ops,
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Protobuf(CollectionOpsResponse {
            ops: stored.into_iter().map(op_to_proto).collect(),
            current_epoch,
            latest_seq,
            has_more: false,
        }),
    ))
}

#[derive(serde::Deserialize)]
pub struct GetOpsQuery {
    pub epoch: u64,
    #[serde(default)]
    pub after_seq: u64,
    #[serde(default = "default_get_ops_limit")]
    pub limit: u32,
}

fn default_get_ops_limit() -> u32 {
    200
}

pub async fn get_collection_ops(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(collection_id): Path<String>,
    Query(query): Query<GetOpsQuery>,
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

    let (ops, current_epoch, latest_seq, has_more) = state
        .db_call_result(move |db| {
            db.get_collection_ops(
                &collection_id,
                &auth.identity_id,
                query.epoch,
                query.after_seq,
                query.limit,
            )
        })
        .await?;

    Ok(Protobuf(CollectionOpsResponse {
        ops: ops.into_iter().map(op_to_proto).collect(),
        current_epoch,
        latest_seq,
        has_more,
    }))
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
    let max_snap = state.config.relay.max_snapshot_bytes;
    if payload.snapshot_blob.len() > max_snap {
        return Err(Error::BadRequest(format!(
            "Snapshot exceeds maximum allowed size ({max_snap} bytes)"
        )));
    }

    let parsed_cid = Uuid::parse_str(&payload.collection_id)
        .map_err(|e| Error::BadRequest(format!("Invalid collection_id UUID: {e}")))?;
    let created_at_nanos = parse_rfc3339_nanos(&payload.created_at)?;

    // Strictly bind signer_device_id and signer_verifying_key to the authenticated active device
    if !payload.signer_device_id.is_empty() && payload.signer_device_id != auth.device_id {
        return Err(Error::Auth(
            "Snapshot signer_device_id does not match authenticated device".to_string(),
        ));
    }
    let effective_signer_device = auth.device_id.clone();
    let signer_vk_bytes = payload.signer_verifying_key.clone();
    let auth_dev_check = auth.device_id.clone();
    let auth_id_check = identity_id.clone();
    let device_pk_opt = state
        .db_call(move |db| db.get_active_device_public_key(&auth_dev_check, &auth_id_check))
        .await?;
    match device_pk_opt {
        Some(pk)
            if pk.len() == signer_vk_bytes.len()
                && pk
                    .iter()
                    .zip(&signer_vk_bytes)
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0 => {}
        _ => {
            return Err(Error::Auth(
                "Snapshot signer_verifying_key does not match authenticated active device key"
                    .to_string(),
            ));
        }
    }

    let effective_signer_identity = if payload.signer_identity_id.is_empty() {
        identity_id.clone()
    } else if payload.signer_identity_id != identity_id {
        return Err(Error::Auth(
            "Snapshot signer_identity_id does not match authenticated identity".to_string(),
        ));
    } else {
        payload.signer_identity_id.clone()
    };

    let transcript = build_epoch_snapshot_transcript(
        &parsed_cid,
        payload.epoch,
        payload.parent_epoch,
        payload.parent_through_seq,
        payload.rotation_generation,
        &payload.epoch_key_fingerprint,
        payload.through_seq,
        payload.allow_offline_access,
        payload.rotation_pending,
        &effective_signer_identity,
        &effective_signer_device,
        &payload.signer_verifying_key,
        created_at_nanos,
        &payload.snapshot_blob,
    );
    verify_active_signer_key(
        &payload.signer_verifying_key,
        &transcript,
        &payload.signature,
    )?;

    let push_epoch = payload.epoch;
    let push_seq = payload.through_seq;
    let push_rot_gen = payload.rotation_generation;
    let record = CollectionSnapshotRecord {
        collection_id: payload.collection_id,
        epoch: payload.epoch,
        parent_epoch: payload.parent_epoch,
        parent_through_seq: payload.parent_through_seq,
        rotation_generation: payload.rotation_generation,
        epoch_key_fingerprint: payload.epoch_key_fingerprint,
        through_seq: payload.through_seq,
        allow_offline_access: payload.allow_offline_access,
        rotation_pending: payload.rotation_pending,
        signer_identity_id: effective_signer_identity,
        signer_device_id: effective_signer_device,
        signer_verifying_key: payload.signer_verifying_key,
        snapshot_blob: payload.snapshot_blob,
        signature: payload.signature,
        created_at: payload.created_at,
    };

    state
        .db_call_result(move |db| db.upsert_collection_snapshot(&identity_id, &record))
        .await?;

    crate::signaling::broadcast_collection_change(
        &state,
        &collection_id,
        push_epoch,
        push_seq,
        push_rot_gen,
        CollectionChangeKind::Snapshot,
    )
    .await;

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

    let row = state
        .db_call_result(move |db| db.get_collection_snapshot(&auth.identity_id, &collection_id))
        .await?
        .ok_or(Error::NotFound)?;

    Ok(Protobuf(CollectionEpochSnapshot {
        collection_id: row.collection_id,
        epoch: row.epoch,
        parent_epoch: row.parent_epoch,
        parent_through_seq: row.parent_through_seq,
        rotation_generation: row.rotation_generation,
        epoch_key_fingerprint: row.epoch_key_fingerprint,
        through_seq: row.through_seq,
        allow_offline_access: row.allow_offline_access,
        rotation_pending: row.rotation_pending,
        signer_identity_id: row.signer_identity_id,
        signer_device_id: row.signer_device_id,
        signer_verifying_key: row.signer_verifying_key,
        snapshot_blob: row.snapshot_blob,
        signature: row.signature,
        created_at: row.created_at,
    }))
}

pub async fn tombstone_collection(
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

    let payload =
        CollectionTombstone::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;
    if payload.collection_id != collection_id {
        return Err(Error::BadRequest(
            "Tombstone collection_id does not match URL path".to_string(),
        ));
    }
    let parsed_cid = Uuid::parse_str(&collection_id)
        .map_err(|e| Error::BadRequest(format!("Invalid collection_id UUID: {e}")))?;

    let did_lookup = auth.device_id.clone();
    let device = state
        .db_call(move |db| db.get_device_by_id(&did_lookup))
        .await?
        .ok_or_else(|| Error::Auth("Device not recognized".to_string()))?;

    let transcript = build_tombstone_transcript(
        &parsed_cid,
        &auth.identity_id,
        &auth.device_id,
        &payload.tombstone_blob,
        &payload.deleted_at,
    );
    verify_active_signer_key(&device.public_key, &transcript, &payload.signature)?;

    let rec = CollectionTombstoneRecord {
        collection_id: collection_id.clone(),
        deleted_by_identity_id: auth.identity_id.clone(),
        deleted_by_device_id: auth.device_id,
        tombstone_blob: payload.tombstone_blob,
        signature: payload.signature,
        deleted_at: payload.deleted_at,
    };

    // Delete rows from relay.db first, then remove chunks from relay_attachments.db.
    let notify_devices = state
        .db_call_result(move |db| db.tombstone_collection(&auth.identity_id, &rec))
        .await?;
    let cid_chunks = collection_id.clone();
    let _ = state
        .attachments_call(move |adb| adb.delete_collection_chunks(&cid_chunks))
        .await?;

    crate::signaling::broadcast_collection_change_to_devices(
        &state,
        &notify_devices,
        &collection_id,
        0,
        0,
        0,
        CollectionChangeKind::Tombstone,
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_collection_tombstone(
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

    let row = state
        .db_call_result(move |db| db.get_collection_tombstone(&collection_id, &auth.identity_id))
        .await?
        .ok_or(Error::NotFound)?;

    Ok(Protobuf(CollectionTombstone {
        collection_id: row.collection_id,
        deleted_by_identity_id: row.deleted_by_identity_id,
        deleted_by_device_id: row.deleted_by_device_id,
        tombstone_blob: row.tombstone_blob,
        signature: row.signature,
        deleted_at: row.deleted_at,
    }))
}

pub async fn init_collection_attachment(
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

    let req = AttachmentInitRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;
    let chunk_size = state.config.relay.attachment_chunk_bytes as u32;
    let max_att = state.config.relay.max_attachment_bytes;
    let max_col_att = state.config.relay.max_collection_attachment_bytes;
    let att_id = req.attachment_id.clone();

    let expires_at = state
        .db_call_result(move |db| {
            db.init_collection_attachment(
                &collection_id,
                &auth.identity_id,
                &req.attachment_id,
                &req.item_id,
                req.epoch,
                &req.epoch_key_fingerprint,
                &req.wrapped_attachment_key,
                &req.encrypted_metadata,
                req.total_bytes,
                chunk_size,
                req.total_chunks,
                max_att,
                max_col_att,
            )
        })
        .await?;

    Ok((
        StatusCode::CREATED,
        Protobuf(AttachmentInitResponse {
            attachment_id: att_id,
            chunk_size,
            expires_at,
        }),
    ))
}

pub async fn put_attachment_chunk(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path((collection_id, attachment_id, chunk_index)): Path<(String, String, u32)>,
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

    let req =
        AttachmentChunkUploadRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;

    let cid_check = collection_id.clone();
    let att_check = attachment_id.clone();
    let rec = state
        .db_call_result(move |db| {
            db.require_attachment_uploader(&cid_check, &att_check, &auth.identity_id)
        })
        .await?;
    if rec.status != "uploading" {
        return Err(Error::Conflict(format!(
            "Attachment is not accepting chunks in status '{}'",
            rec.status
        )));
    }
    if let Some(ref exp) = rec.expires_at {
        let exp_dt = chrono::DateTime::parse_from_rfc3339(exp.trim()).map_err(|_| {
            Error::Conflict("Attachment upload session has invalid expiration".to_string())
        })?;
        if exp_dt.with_timezone(&chrono::Utc) <= chrono::Utc::now() {
            return Err(Error::Conflict(
                "Attachment upload session has expired".to_string(),
            ));
        }
    }
    if chunk_index >= rec.total_chunks {
        return Err(Error::BadRequest(format!(
            "chunk_index {chunk_index} out of bounds (total_chunks = {})",
            rec.total_chunks
        )));
    }
    // Enforce exact per-chunk plaintext bounds matching declared total_bytes (prevents quota amplification).
    let expected_plain_len = if chunk_index + 1 < rec.total_chunks {
        rec.chunk_size as u64
    } else {
        rec.total_bytes
            .saturating_sub((chunk_index as u64).saturating_mul(rec.chunk_size as u64))
    };
    if req.ciphertext.len() != (expected_plain_len as usize).saturating_add(AEAD_OVERHEAD_BYTES) {
        return Err(Error::BadRequest(format!(
            "Chunk {chunk_index} ciphertext size mismatch: expected {} bytes, got {}",
            (expected_plain_len as usize).saturating_add(AEAD_OVERHEAD_BYTES),
            req.ciphertext.len()
        )));
    }

    let att_put = attachment_id.clone();
    let cid_put = collection_id.clone();
    let sha = req.sha256.clone();
    let ct = req.ciphertext;
    let (newly_inserted, committed_count) = state
        .attachments_call(move |adb| {
            let inserted = adb.put_chunk(&att_put, &cid_put, chunk_index, &ct, &sha)?;
            let count = adb.count_committed_chunks(&cid_put, &att_put)?;
            Ok((inserted, count))
        })
        .await?;

    let cid_update = collection_id.clone();
    let att_update = attachment_id.clone();
    if let Err(e) = state
        .db_call_result(move |db| {
            db.set_attachment_committed_chunks(&cid_update, &att_update, committed_count)
        })
        .await
    {
        tracing::warn!(
            "Failed to update committed_chunks for attachment {}/{} (newly_inserted={}): {}",
            collection_id,
            attachment_id,
            newly_inserted,
            e
        );
        // Only delete the chunk if WE inserted it (never delete an existing chunk on idempotent replay).
        if newly_inserted {
            let cid_cleanup = collection_id.clone();
            let att_cleanup = attachment_id.clone();
            let _ = state
                .attachments_call(move |adb| {
                    adb.delete_single_chunk(&cid_cleanup, &att_cleanup, chunk_index)
                })
                .await;
        }
        return Err(e);
    }

    Ok(Protobuf(AttachmentChunkResponse {
        chunk_index,
        sha256: req.sha256,
    }))
}

pub async fn get_attachment_chunk(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path((collection_id, attachment_id, chunk_index)): Path<(String, String, u32)>,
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

    let cid_check = collection_id.clone();
    let att_check = attachment_id.clone();
    let _ = state
        .db_call_result(move |db| {
            db.get_collection_attachment(&cid_check, &att_check, &auth.identity_id)
        })
        .await?;

    let (ciphertext, sha256) = state
        .attachments_call(move |adb| adb.get_chunk(&attachment_id, &collection_id, chunk_index))
        .await?
        .ok_or(Error::NotFound)?;

    let mut resp_headers = HeaderMap::new();
    if let Ok(val) = hex::encode(&sha256).parse() {
        resp_headers.insert("X-Chunk-Sha256", val);
    }
    Ok((resp_headers, ciphertext))
}

pub async fn get_attachment_status(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path((collection_id, attachment_id)): Path<(String, String)>,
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

    let cid_check = collection_id.clone();
    let att_check = attachment_id.clone();
    let rec = state
        .db_call_result(move |db| {
            db.get_collection_attachment(&cid_check, &att_check, &auth.identity_id)
        })
        .await?;

    let cid_idx = collection_id.clone();
    let att_idx = attachment_id.clone();
    let committed_indices = state
        .attachments_call(move |adb| adb.committed_chunk_indices(&cid_idx, &att_idx))
        .await?;

    Ok(Protobuf(AttachmentStatusResponse {
        attachment_id,
        status: rec.status,
        committed_indices,
        total_chunks: rec.total_chunks,
    }))
}

pub async fn complete_collection_attachment(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path((collection_id, attachment_id)): Path<(String, String)>,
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

    let cid_check = collection_id.clone();
    let att_check = attachment_id.clone();
    let rec = state
        .db_call_result(move |db| {
            db.require_attachment_uploader(&cid_check, &att_check, &auth.identity_id)
        })
        .await?;
    if let Some(ref exp) = rec.expires_at {
        let exp_dt = chrono::DateTime::parse_from_rfc3339(exp.trim()).map_err(|_| {
            Error::Conflict("Attachment upload session has invalid expiration".to_string())
        })?;
        if exp_dt.with_timezone(&chrono::Utc) <= chrono::Utc::now() {
            return Err(Error::Conflict(
                "Attachment upload session has expired".to_string(),
            ));
        }
    }

    let cid_count = collection_id.clone();
    let att_count = attachment_id.clone();
    let committed_chunks = state
        .attachments_call(move |adb| adb.count_committed_chunks(&cid_count, &att_count))
        .await?;
    if committed_chunks != rec.total_chunks {
        return Err(Error::Conflict(format!(
            "Cannot complete attachment: {committed_chunks}/{} chunks committed",
            rec.total_chunks
        )));
    }

    state
        .db_call_result(move |db| {
            db.mark_attachment_complete(&collection_id, &attachment_id, committed_chunks)
        })
        .await?;

    Ok(StatusCode::OK)
}

pub async fn delete_collection_attachment(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path((collection_id, attachment_id)): Path<(String, String)>,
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

    let cid_del = collection_id.clone();
    let att_db = attachment_id.clone();
    state
        .db_call_result(move |db| {
            db.delete_collection_attachment(&cid_del, &att_db, &auth.identity_id)
        })
        .await?;

    let _ = state
        .attachments_call(move |adb| adb.delete_attachment_chunks(&collection_id, &attachment_id))
        .await?;

    Ok(StatusCode::NO_CONTENT)
}
