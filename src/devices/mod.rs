use crate::{
    Error, Result,
    db::DeviceRegistrationResult,
    proto::Protobuf,
    server::{AppState, TlsVerifiedClientCert},
    signaling::OutboundFrame,
};
use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
};
use chrono::Utc;
use indidus_relay_proto::signaling::{
    CollectionChangeKind, DeviceInfo, DeviceListResponse, DeviceStatusPush, ErrorMessage,
    MailboxPush, RegisterDeviceRequest, RegisterDeviceResponse, RevokeDeviceRelayRequest,
    SignalingMessage, WipeAckPush, WipeAckRequest, signaling_message::Content,
};
use prost::Message;
use std::sync::Arc;

#[derive(serde::Deserialize)]
struct RemoteWipeCommandPayload {
    command_id: String,
    identity_id: String,
    user_id: String,
    target_device_id: String,
    revoker_device_id: String,
    revocation_epoch: u64,
    timestamp: String,
    reason: String,
    signature: Vec<u8>,
}

#[derive(serde::Deserialize)]
struct WipeAckPayload {
    device_id: String,
    identity_id: String,
    timestamp: String,
    signature: Vec<u8>,
}

#[derive(prost::Message)]
struct GateRevokeRequest {
    #[prost(string, tag = "1")]
    serial: String,
    #[prost(string, optional, tag = "2")]
    reason: Option<String>,
    #[prost(string, optional, tag = "3")]
    common_name: Option<String>,
    #[prost(string, optional, tag = "4")]
    device_id: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct VerifyActiveDeviceRequest {
    pub username: String,
    pub device_id: String,
}

#[derive(serde::Serialize)]
pub struct VerifyActiveDeviceResponse {
    pub active: bool,
}

/// `POST /devices` — Registers device `#2..N` using client-supplied `device_id` and
/// a `registration_proof` signed by the account's `RevocationRootKeypair`.
pub async fn register_device(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    body: Bytes,
) -> Result<impl IntoResponse> {
    let payload =
        RegisterDeviceRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;

    let device_id = payload.device_id.trim().to_string();
    if device_id.is_empty() || device_id.len() > 128 || device_id.contains('|') {
        return Err(Error::BadRequest(
            "Valid non-empty device_id is required".to_string(),
        ));
    }

    let req_time = crate::auth::parse_request_timestamp(&payload.timestamp)?;
    let now = Utc::now().timestamp();
    if (i128::from(now) - i128::from(req_time)).abs() > 60 {
        return Err(Error::Auth("Device registration expired".to_string()));
    }

    let pk_hex = payload.public_key.trim().to_string();
    let pk_bytes = hex::decode(&pk_hex)
        .map_err(|_| Error::BadRequest("Invalid public key hex".to_string()))?;
    crypto::HybridVerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| Error::BadRequest(format!("Invalid hybrid device public key: {e}")))?;

    let kem_pk_hex = payload.kem_public_key.trim().to_string();
    let kem_pk_bytes = hex::decode(&kem_pk_hex)
        .map_err(|_| Error::BadRequest("Invalid kem_public_key hex".to_string()))?;
    crypto::HybridKemPublicKey::from_bytes(&kem_pk_bytes)
        .map_err(|e| Error::BadRequest(format!("Invalid hybrid device kem_public_key: {e}")))?;

    let id_input = payload.identity_id.clone();
    let rec = state
        .db_call(move |db| {
            if let Some(found) = db.get_identity_record_by_id(&id_input)? {
                return Ok(Some(found));
            }
            db.get_identity_record_by_username(&id_input)
        })
        .await?
        .ok_or_else(|| Error::Auth("Identity not found".to_string()))?;

    if state.config.tls.enabled && state.config.gate.mtls_required {
        let verified = client_cert.0.as_ref().ok_or_else(|| {
            Error::Auth("Valid ML-DSA-87 mTLS client certificate required".to_string())
        })?;
        if verified.common_name.as_deref() != Some(rec.username.as_str()) {
            return Err(Error::Auth(
                "mTLS certificate CN does not match account".to_string(),
            ));
        }
        if verified.device_id.as_deref() != Some(device_id.as_str()) {
            return Err(Error::Auth(
                "mTLS certificate OU does not match device_id".to_string(),
            ));
        }
    }

    let rev_pk = rec
        .revocation_authority_pk
        .ok_or_else(|| Error::Auth("Identity missing revocation authority key".to_string()))?;
    let sig_bytes = hex::decode(payload.registration_proof.trim())
        .map_err(|_| Error::BadRequest("Invalid registration_proof hex".to_string()))?;
    let proof_msg = format!(
        "REGISTER_DEVICE|{}|{}|{}|{}|{}",
        payload.identity_id, device_id, pk_hex, kem_pk_hex, payload.timestamp
    );
    if !crate::auth::verify_signature(&proof_msg, &rev_pk, &sig_bytes) {
        return Err(Error::Auth(
            "Invalid revocation-authority registration proof".to_string(),
        ));
    }

    let replay_key = hex::encode(crypto::hmac::sha512(
        &[b"reg-device:".as_slice(), &sig_bytes].concat(),
    ));
    if !state.record_replay_token(&replay_key) {
        return Err(Error::Auth(
            "Replayed device registration proof rejected".to_string(),
        ));
    }

    if let Some(ref name) = payload.name {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed.chars().count() > 64
            || trimmed.chars().any(char::is_control)
        {
            return Err(Error::BadRequest(
                "Device name must be 1-64 valid characters".to_string(),
            ));
        }
    }

    let did = device_id.clone();
    let iid = rec.id.clone();
    let d_name = payload.name.clone();
    let d_node = payload.node_id.clone();
    let proto_ver = payload.protocol_version;
    let proof_for_db = (payload.identity_id == rec.id).then_some(sig_bytes);
    let ts_for_db = (payload.identity_id == rec.id).then_some(payload.timestamp.clone());

    let outcome = state
        .db_call(move |db| {
            db.create_device_with_id(
                &did,
                &iid,
                &pk_bytes,
                &kem_pk_bytes,
                d_name.as_deref(),
                proto_ver,
                d_node.as_deref(),
                proof_for_db.as_deref(),
                ts_for_db.as_deref(),
            )
        })
        .await?;

    match outcome {
        DeviceRegistrationResult::Created | DeviceRegistrationResult::AlreadyExistsSameIdentity => {
            if matches!(outcome, DeviceRegistrationResult::Created) {
                let iid_notify = rec.id.clone();
                if let Ok(affected) = state
                    .db_call(move |db| db.get_affected_collections_for_identity(&iid_notify))
                    .await
                {
                    for (col_id, epoch, rot_gen) in affected {
                        crate::signaling::broadcast_collection_change(
                            &state,
                            &col_id,
                            epoch,
                            0,
                            rot_gen,
                            CollectionChangeKind::Member,
                        )
                        .await;
                    }
                }
            }
            Ok((
                StatusCode::CREATED,
                Protobuf(RegisterDeviceResponse { id: device_id }),
            ))
        }
        DeviceRegistrationResult::ConflictDifferentIdentity => Err(Error::Conflict(
            "device_id is already registered to a different account or key".to_string(),
        )),
        DeviceRegistrationResult::ConflictRevoked => Err(Error::DeviceRevoked(
            "device_id was previously revoked and cannot re-register".to_string(),
        )),
        DeviceRegistrationResult::MaxDevicesExceeded => Err(Error::BadRequest(
            "Maximum active devices (20) reached for this account".to_string(),
        )),
    }
}

pub async fn list_devices(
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

    let id = auth.identity_id;
    let devices = state
        .db_call(move |db| db.get_devices_by_identity(&id))
        .await?;

    let device_infos = devices
        .into_iter()
        .map(|d| DeviceInfo {
            id: d.id,
            public_key: d.public_key,
            name: d.name,
            last_active: d.last_active,
            protocol_version: d.protocol_version,
            node_id: d.node_id,
            status: d.status,
            wipe_stage: d.wipe_stage,
            added_at: d.added_at,
            revoked_at: d.revoked_at,
            wipe_acked_at: d.wipe_acked_at,
            kem_public_key: d.kem_public_key,
        })
        .collect();

    Ok(Protobuf(DeviceListResponse {
        devices: device_infos,
    }))
}

/// `POST /devices/{id}/revoke` — Atomically revokes `target_device_id` and queues `RemoteWipeCommand`.
pub async fn revoke_device(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(target_device_id): Path<String>,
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
        RevokeDeviceRelayRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;

    let req_time = crate::auth::parse_request_timestamp(&payload.timestamp)?;
    let now = Utc::now().timestamp();
    if (i128::from(now) - i128::from(req_time)).abs() > 60 {
        return Err(Error::Auth("Revocation request expired".to_string()));
    }

    let wipe_cmd: RemoteWipeCommandPayload =
        serde_json::from_slice(&payload.remote_wipe_command)
            .map_err(|e| Error::BadRequest(format!("Invalid remote_wipe_command JSON: {e}")))?;

    if wipe_cmd.target_device_id != target_device_id {
        return Err(Error::BadRequest(
            "remote_wipe_command target_device_id does not match URL path".to_string(),
        ));
    }
    if wipe_cmd.revocation_epoch != payload.revocation_epoch {
        return Err(Error::BadRequest(
            "remote_wipe_command epoch mismatch".to_string(),
        ));
    }

    if wipe_cmd.identity_id != auth.identity_id
        || wipe_cmd.revoker_device_id != auth.device_id
        || wipe_cmd.user_id.trim().is_empty()
        || wipe_cmd.user_id != payload.user_id
    {
        return Err(Error::Auth(
            "remote_wipe_command identity/user/revoker fields do not match authenticated caller"
                .to_string(),
        ));
    }

    let id_lookup = auth.identity_id.clone();
    let rec = state
        .db_call(move |db| db.get_identity_record_by_id(&id_lookup))
        .await?
        .ok_or(Error::NotFound)?;

    if payload.revocation_epoch != rec.revocation_epoch {
        return Err(Error::Conflict("Stale revocation epoch".to_string()));
    }
    let rev_pk = rec
        .revocation_authority_pk
        .ok_or_else(|| Error::BadRequest("Identity has no revocation authority key".to_string()))?;

    let canonical_wipe = format!(
        "REMOTE_WIPE|{}|{}|{}|{}|{}|{}|{}|{}",
        wipe_cmd.command_id,
        wipe_cmd.identity_id,
        wipe_cmd.user_id,
        wipe_cmd.target_device_id,
        wipe_cmd.revoker_device_id,
        wipe_cmd.revocation_epoch,
        wipe_cmd.timestamp,
        wipe_cmd.reason
    );
    if !crate::auth::verify_signature(&canonical_wipe, &rev_pk, &wipe_cmd.signature) {
        return Err(Error::Auth(
            "Invalid revocation-authority signature on RemoteWipeCommand".to_string(),
        ));
    }
    if !payload.master_auth_signature.trim().is_empty() {
        let master_sig = hex::decode(payload.master_auth_signature.trim())
            .map_err(|_| Error::BadRequest("Invalid master_auth_signature hex".to_string()))?;
        if master_sig != wipe_cmd.signature
            && !crate::auth::verify_signature(&canonical_wipe, &rev_pk, &master_sig)
        {
            return Err(Error::Auth("Invalid master_auth_signature".to_string()));
        }
    }

    if !payload.rotation_chain.is_empty() {
        serde_json::from_slice::<serde_json::Value>(&payload.rotation_chain)
            .map_err(|e| Error::BadRequest(format!("Invalid rotation_chain JSON: {e}")))?;
    }

    let iid = auth.identity_id.clone();
    let t_did = target_device_id.clone();
    let cmd_bytes = payload.remote_wipe_command.clone();
    let chain_bytes = if payload.rotation_chain.is_empty() {
        None
    } else {
        Some(payload.rotation_chain.clone())
    };
    let revoked = state
        .db_call(move |db| {
            db.revoke_device_with_mailbox(&iid, &t_did, &cmd_bytes, chain_bytes.as_deref())
        })
        .await?;
    if !revoked {
        return Err(Error::NotFound);
    }

    // Notify affected collections so the next online Owner/Admin rotates keys.
    let iid_cols = auth.identity_id.clone();
    if let Ok(affected) = state
        .db_call(move |db| db.get_affected_collections_for_identity(&iid_cols))
        .await
    {
        for (col_id, epoch, rot_gen) in affected {
            crate::signaling::broadcast_collection_change(
                &state,
                &col_id,
                epoch,
                0,
                rot_gen,
                CollectionChangeKind::RotationPending,
            )
            .await;
        }
    }

    // Deliver rotation_chain + RemoteWipeCommand immediately if target is online, then sever its WS.
    if let Some((_, target_tx)) = state.peers.remove(&target_device_id) {
        if !payload.rotation_chain.is_empty() {
            let _ = target_tx
                .send(OutboundFrame::fire_and_forget(SignalingMessage {
                    content: Some(Content::MailboxPush(MailboxPush {
                        payload: payload.rotation_chain,
                    })),
                }))
                .await;
        }
        let _ = target_tx
            .send(OutboundFrame::fire_and_forget(SignalingMessage {
                content: Some(Content::MailboxPush(MailboxPush {
                    payload: payload.remote_wipe_command,
                })),
            }))
            .await;
        let _ = target_tx
            .send(OutboundFrame::fire_and_forget(SignalingMessage {
                content: Some(Content::ErrorMessage(ErrorMessage {
                    message: "DeviceRevoked".to_string(),
                })),
            }))
            .await;
    }

    // Notify active sibling devices via WebSocket push.
    let iid_siblings = auth.identity_id.clone();
    if let Ok(siblings) = state
        .db_call(move |db| db.get_active_device_ids_by_identity(&iid_siblings))
        .await
    {
        let push = SignalingMessage {
            content: Some(Content::DeviceStatusPush(DeviceStatusPush {
                device_id: target_device_id.clone(),
                status: "revoked".to_string(),
                wipe_stage: 2,
            })),
        };
        for sibling_id in siblings {
            if let Some(tx) = state.peers.get(&sibling_id).map(|e| e.value().clone()) {
                let _ = tx.send(OutboundFrame::fire_and_forget(push.clone())).await;
            }
        }
    }

    Ok(StatusCode::OK)
}

/// `POST /devices/{id}/wipe-ack` — Server-TLS-only endpoint accepting a pre-signed `WipeAck`
/// proof from a revoked device whose local credentials have already been erased.
pub async fn wipe_ack(
    State(state): State<Arc<AppState>>,
    Path(target_device_id): Path<String>,
    body: Bytes,
) -> Result<impl IntoResponse> {
    let payload = WipeAckRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;

    let ack: WipeAckPayload = serde_json::from_slice(&payload.wipe_ack_blob)
        .map_err(|e| Error::BadRequest(format!("Invalid wipe_ack_blob JSON: {e}")))?;
    if ack.device_id != target_device_id {
        return Err(Error::BadRequest(
            "WipeAck device_id does not match path parameter".to_string(),
        ));
    }

    let did_lookup = target_device_id.clone();
    let (device, identity) = state
        .db_call(move |db| db.get_device_auth_info(&did_lookup))
        .await?
        .ok_or(Error::NotFound)?;

    if ack.identity_id != identity.id && ack.identity_id != identity.username {
        return Err(Error::Auth(
            "WipeAck identity_id does not match device account".to_string(),
        ));
    }
    if device.status != "revoked" {
        return Err(Error::Conflict(
            "Device is not in revoked state".to_string(),
        ));
    }

    let canonical = format!(
        "DEVICE_WIPE_ACK|{}|{}|{}",
        ack.device_id, ack.identity_id, ack.timestamp
    );
    if !crate::auth::verify_signature(&canonical, &device.public_key, &ack.signature) {
        return Err(Error::Auth("Invalid WipeAck device signature".to_string()));
    }

    let did_record = target_device_id.clone();
    let iid_record = identity.id.clone();
    let ack_blob = payload.wipe_ack_blob.clone();
    let recorded = state
        .db_call(move |db| db.record_wipe_ack(&did_record, &iid_record, &ack_blob))
        .await?;
    if !recorded {
        return Err(Error::Conflict(
            "Wipe acknowledgement already recorded".to_string(),
        ));
    }

    state.peers.remove(&target_device_id);

    // Push WipeAckPush to active siblings.
    let acked_at = Utc::now().to_rfc3339();
    let iid_siblings = identity.id.clone();
    if let Ok(siblings) = state
        .db_call(move |db| db.get_active_device_ids_by_identity(&iid_siblings))
        .await
    {
        let push = SignalingMessage {
            content: Some(Content::WipeAckPush(WipeAckPush {
                device_id: target_device_id.clone(),
                wipe_ack_blob: payload.wipe_ack_blob,
                acked_at,
            })),
        };
        for sibling_id in siblings {
            if let Some(tx) = state.peers.get(&sibling_id).map(|e| e.value().clone()) {
                let _ = tx.send(OutboundFrame::fire_and_forget(push.clone())).await;
            }
        }
    }

    // Trigger deferred Gate certificate revocation asynchronously / best-effort.
    if let Some(gate_url) = state
        .config
        .gate
        .gate_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let revoke_url = format!("{}/ca/revoke", gate_url.trim_end_matches('/'));
        let gate_req = GateRevokeRequest {
            serial: String::new(),
            reason: Some("remote_wipe_acked".to_string()),
            common_name: Some(identity.username),
            device_id: Some(target_device_id),
        };
        let encoded = gate_req.encode_to_vec();
        let mut builder = state
            .http_client
            .post(&revoke_url)
            .header("Content-Type", "application/x-protobuf")
            .body(encoded);
        if let Some(secret) = state.config.gate.internal_api_secret.as_deref() {
            builder = builder.header("X-Internal-Secret", secret);
        }
        let _ = builder.send().await;
    }

    Ok(StatusCode::OK)
}

/// `POST /devices/verify-active` — Internal endpoint queried by `indidus-gate` `/ca/renew`.
pub async fn verify_active_device(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    remote: Option<Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<VerifyActiveDeviceRequest>,
) -> Result<Json<VerifyActiveDeviceResponse>> {
    crate::auth::verify_internal_secret(&state, &headers, remote, "/devices/verify-active")?;
    let active = state
        .db_call(move |db| db.verify_active_device_for_username(&req.username, &req.device_id))
        .await?;
    Ok(Json(VerifyActiveDeviceResponse { active }))
}
