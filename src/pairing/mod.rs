use crate::{
    Error, Result,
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
use indidus_relay_proto::signaling::{
    CreatePairingCodeRequest, PollPakeConfirmResponse, ResolvePairingCodeRequest,
    ResolvePairingCodeResponse, SubmitPakeConfirmRequest,
};
use prost::Message;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct PairingCodeSlot {
    pub owner_identity_id: String,
    pub sender_ephemeral_pk: String,
    pub pake_msg1: Vec<u8>,
    pub encrypted_locator: Vec<u8>,
    pub pake_msg2: Option<Vec<u8>>,
    pub attempts: u32,
    pub expires_at: std::time::Instant,
}

const MAX_PAIRING_RESOLVE_ATTEMPTS: u32 = 5;
const MAX_ACTIVE_PAIRING_CODES_PER_IDENTITY: usize = 5;

/// `POST /pairing/codes` — Active device publishes an ephemeral 4-char lookup slot
/// holding its PAKE message 1 and encrypted LAN/Relay locator bundle (max 300s TTL).
pub async fn create_pairing_code(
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
        CreatePairingCodeRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;

    let lookup_id = payload.lookup_id.trim().to_string();
    if lookup_id.len() < 4 || lookup_id.len() > 64 || lookup_id.contains('/') {
        return Err(Error::BadRequest(
            "lookup_id must be between 4 and 64 characters".to_string(),
        ));
    }
    if payload.ttl_seconds == 0 || payload.ttl_seconds > 300 {
        return Err(Error::BadRequest(
            "ttl_seconds must be between 1 and 300 seconds".to_string(),
        ));
    }
    if payload.pake_msg1.is_empty() || payload.pake_msg1.len() > 8192 {
        return Err(Error::BadRequest("Invalid pake_msg1 size".to_string()));
    }
    if payload.encrypted_locator.len() > 16384 {
        return Err(Error::BadRequest("encrypted_locator too large".to_string()));
    }

    let now = std::time::Instant::now();
    let _guard = state.pairing_lock.lock().unwrap_or_else(|e| e.into_inner());
    let active_for_owner = state
        .pairing_sessions
        .iter()
        .filter(|entry| {
            entry.key().as_str() != lookup_id
                && entry.value().owner_identity_id == auth.identity_id
                && entry.value().expires_at > now
        })
        .count();
    if active_for_owner >= MAX_ACTIVE_PAIRING_CODES_PER_IDENTITY {
        return Err(Error::TooManyRequests(
            "Maximum active pairing codes per account reached".to_string(),
        ));
    }

    let slot = PairingCodeSlot {
        owner_identity_id: auth.identity_id,
        sender_ephemeral_pk: payload.sender_ephemeral_pk,
        pake_msg1: payload.pake_msg1,
        encrypted_locator: payload.encrypted_locator,
        pake_msg2: None,
        attempts: 0,
        expires_at: now + std::time::Duration::from_secs(u64::from(payload.ttl_seconds)),
    };
    state.pairing_sessions.insert(lookup_id, slot);

    Ok(StatusCode::CREATED)
}

/// `POST /pairing/codes/resolve` — Server-TLS-only endpoint for a fresh unauthenticated
/// receiving device to fetch PAKE msg1 + encrypted locator using a 4-char `lookup_id`.
/// Enforces max 5 attempts per slot before invalidation.
pub async fn resolve_pairing_code(
    State(state): State<Arc<AppState>>,
    Protobuf(payload): Protobuf<ResolvePairingCodeRequest>,
) -> Result<impl IntoResponse> {
    let lookup_id = payload.lookup_id.trim().to_string();
    if lookup_id.is_empty() {
        return Err(Error::BadRequest("lookup_id is required".to_string()));
    }

    let _guard = state.pairing_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut slot = state
        .pairing_sessions
        .get(&lookup_id)
        .ok_or(Error::NotFound)?;

    if slot.attempts >= MAX_PAIRING_RESOLVE_ATTEMPTS {
        state.pairing_sessions.invalidate(&lookup_id);
        return Err(Error::TooManyRequests(
            "Pairing code resolve attempt limit reached".to_string(),
        ));
    }

    slot.attempts += 1;
    let resp = ResolvePairingCodeResponse {
        sender_ephemeral_pk: slot.sender_ephemeral_pk.clone(),
        pake_msg1: slot.pake_msg1.clone(),
        encrypted_locator: slot.encrypted_locator.clone(),
    };
    state.pairing_sessions.insert(lookup_id, slot);

    Ok(Protobuf(resp))
}

/// `POST /pairing/codes/{lookup_id}/confirm` — Server-TLS-only endpoint for the
/// receiving device to submit its PAKE message 2 confirmation.
pub async fn submit_pake_confirm(
    State(state): State<Arc<AppState>>,
    Path(lookup_id): Path<String>,
    Protobuf(payload): Protobuf<SubmitPakeConfirmRequest>,
) -> Result<impl IntoResponse> {
    let id = lookup_id.trim().to_string();
    if !payload.lookup_id.trim().is_empty() && payload.lookup_id.trim() != id {
        return Err(Error::BadRequest(
            "lookup_id path does not match payload".to_string(),
        ));
    }
    if payload.pake_msg2.is_empty() || payload.pake_msg2.len() > 8192 {
        return Err(Error::BadRequest("Invalid pake_msg2 size".to_string()));
    }

    let _guard = state.pairing_lock.lock().unwrap_or_else(|e| e.into_inner());
    let mut slot = state.pairing_sessions.get(&id).ok_or(Error::NotFound)?;
    if slot.pake_msg2.is_some() {
        return Err(Error::Conflict(
            "PAKE confirmation already submitted for this slot".to_string(),
        ));
    }
    slot.pake_msg2 = Some(payload.pake_msg2);
    state.pairing_sessions.insert(id, slot);

    Ok(StatusCode::OK)
}

/// `GET /pairing/codes/{lookup_id}/confirm` — Initiator polls for receiver's PAKE message 2.
pub async fn poll_pake_confirm(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(lookup_id): Path<String>,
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

    let id = lookup_id.trim().to_string();
    let slot = state.pairing_sessions.get(&id).ok_or(Error::NotFound)?;
    if slot.owner_identity_id != auth.identity_id {
        return Err(Error::Auth(
            "Not authorized to poll this pairing slot".to_string(),
        ));
    }
    if let Some(pake_msg2) = slot.pake_msg2 {
        Ok(Protobuf(PollPakeConfirmResponse { pake_msg2 }).into_response())
    } else {
        Ok(StatusCode::NO_CONTENT.into_response())
    }
}

/// `DELETE /pairing/codes/{lookup_id}` — Cancels an active pairing slot.
pub async fn delete_pairing_code(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(lookup_id): Path<String>,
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

    let key = lookup_id.trim().to_string();
    let _guard = state.pairing_lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(slot) = state.pairing_sessions.get(&key) {
        if slot.owner_identity_id != auth.identity_id {
            return Err(Error::Auth(
                "Not authorized to delete this pairing slot".to_string(),
            ));
        }
        state.pairing_sessions.invalidate(&key);
    }
    Ok(StatusCode::NO_CONTENT)
}
