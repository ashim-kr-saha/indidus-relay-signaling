use crate::{
    Error, Result,
    db::IdentityRegistrationResult,
    proto::Protobuf,
    server::{AppState, TlsVerifiedClientCert},
};
use axum::{
    Extension, Json,
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
};
use chrono::{DateTime, Utc};
use indidus_relay_proto::signaling::{
    RegisterIdentityRequest, RegisterIdentityResponse, RegisterSssKeyRequest,
    RevocationRotationRecord, RevocationRotationsList, RotateRevocationKeyRequest,
    UpdateIdentityNameRequest,
};
use prost::Message;
use sha2::{Digest, Sha512};
use std::sync::Arc;

pub fn parse_request_timestamp(raw: &str) -> Result<i64> {
    let trimmed = raw.trim();
    if let Ok(ts) = trimmed.parse::<i64>() {
        return Ok(ts);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Ok(dt.timestamp());
    }
    Err(Error::BadRequest("Invalid timestamp".to_string()))
}

pub async fn register_identity(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Result<impl IntoResponse> {
    let payload = RegisterIdentityRequest::decode(body.as_ref())
        .map_err(|e| Error::BadRequest(e.to_string()))?;
    // 0. Verify native TLS mTLS client certificate (ML-DSA-87 via WebPkiClientVerifier).
    // Spoofable proxy headers (such as X-Client-Cert-Verified) are intentionally never trusted.
    let normalized_device_id = payload.device_id.trim();
    if state.config.gate.mtls_required {
        let verified = client_cert.0.ok_or_else(|| {
            Error::Auth("Valid ML-DSA-87 client certificate required for registration".to_string())
        })?;
        if verified.common_name.as_deref() != Some(payload.username.as_str()) {
            return Err(Error::Auth(
                "mTLS certificate subject does not match registered username".to_string(),
            ));
        }
        if !normalized_device_id.is_empty()
            && let Some(ref cert_did) = verified.device_id
            && cert_did != normalized_device_id
        {
            return Err(Error::Auth(
                "mTLS certificate OU does not match device_id".to_string(),
            ));
        }
    }

    // 1. Verify Proof-of-Work (SHA-512, skipped if difficulty is 0)
    if state.config.auth.registration_difficulty > 0 {
        verify_pow(
            &payload.username,
            payload.pow_nonce,
            state.config.auth.registration_difficulty,
        )?;
    }

    // 2. Decode and validate Hybrid `Ed25519 + ML-DSA-87` Verifying Keys
    let root_pk_bytes = hex::decode(&payload.root_public_key)
        .map_err(|_| Error::BadRequest("Invalid public key hex".to_string()))?;
    crypto::HybridVerifyingKey::from_bytes(&root_pk_bytes).map_err(|e| {
        Error::BadRequest(format!(
            "Invalid hybrid Ed25519+ML-DSA-87 root public key: {}",
            e
        ))
    })?;

    let device_pk_hex = if payload.device_public_key.trim().is_empty() {
        payload.root_public_key.trim().to_string()
    } else {
        payload.device_public_key.trim().to_string()
    };
    let device_pk_bytes = hex::decode(&device_pk_hex)
        .map_err(|_| Error::BadRequest("Invalid device_public_key hex".to_string()))?;
    crypto::HybridVerifyingKey::from_bytes(&device_pk_bytes)
        .map_err(|e| Error::BadRequest(format!("Invalid device_public_key: {}", e)))?;

    let device_kem_pk_hex = payload.device_kem_public_key.trim().to_string();
    let device_kem_pk_bytes = hex::decode(&device_kem_pk_hex)
        .map_err(|_| Error::BadRequest("Invalid device_kem_public_key hex".to_string()))?;
    crypto::HybridKemPublicKey::from_bytes(&device_kem_pk_bytes)
        .map_err(|e| Error::BadRequest(format!("Invalid device_kem_public_key: {}", e)))?;

    let rev_pk_bytes = if payload.revocation_authority_pk.trim().is_empty() {
        return Err(Error::BadRequest(
            "revocation_authority_pk is required".to_string(),
        ));
    } else {
        let bytes = hex::decode(payload.revocation_authority_pk.trim())
            .map_err(|_| Error::BadRequest("Invalid revocation_authority_pk hex".to_string()))?;
        crypto::HybridVerifyingKey::from_bytes(&bytes)
            .map_err(|e| Error::BadRequest(format!("Invalid revocation_authority_pk: {}", e)))?;
        bytes
    };

    let rec_pk_bytes = if payload.recovery_authority_pk.trim().is_empty() {
        return Err(Error::BadRequest(
            "recovery_authority_pk is required".to_string(),
        ));
    } else {
        let bytes = hex::decode(payload.recovery_authority_pk.trim())
            .map_err(|_| Error::BadRequest("Invalid recovery_authority_pk hex".to_string()))?;
        crypto::HybridVerifyingKey::from_bytes(&bytes)
            .map_err(|e| Error::BadRequest(format!("Invalid recovery_authority_pk: {}", e)))?;
        bytes
    };

    let sss_pk_bytes = if let Some(ref sss_hex) = payload.sss_recovery_pk
        && !sss_hex.trim().is_empty()
    {
        let bytes = hex::decode(sss_hex.trim())
            .map_err(|_| Error::BadRequest("Invalid sss_recovery_pk hex".to_string()))?;
        crypto::HybridVerifyingKey::from_bytes(&bytes)
            .map_err(|e| Error::BadRequest(format!("Invalid sss_recovery_pk: {}", e)))?;
        Some(bytes)
    } else {
        None
    };

    let trimmed_name = payload.name.trim();
    if trimmed_name.is_empty()
        || trimmed_name.chars().count() > 64
        || trimmed_name.chars().any(char::is_control)
    {
        return Err(Error::BadRequest(
            "Name must be 1-64 valid characters".to_string(),
        ));
    }

    // 3. Verify Proof-of-Possession of the registered device public key
    let ts_hdr = headers
        .get("X-Timestamp")
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| Error::Auth("Missing X-Timestamp proof-of-possession header".to_string()))?;
    let sig_hdr = headers
        .get("X-Signature")
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| Error::Auth("Missing X-Signature proof-of-possession header".to_string()))?;
    validate_request_signature(
        &device_pk_bytes,
        method.as_str(),
        uri.path(),
        ts_hdr,
        &body,
        sig_hdr,
    )?;

    // 3b. Verify revocation_authority_pk registration proof over identity + device signing + KEM keys
    let reg_proof_bytes = hex::decode(payload.registration_proof.trim())
        .map_err(|_| Error::BadRequest("Invalid registration_proof hex".to_string()))?;
    let reg_proof_msg = format!(
        "REGISTER_IDENTITY|{}|{}|{}|{}|{}",
        payload.username, normalized_device_id, device_pk_hex, device_kem_pk_hex, ts_hdr
    );
    if !verify_signature(&reg_proof_msg, &rev_pk_bytes, &reg_proof_bytes) {
        return Err(Error::Auth(
            "Invalid revocation-authority registration proof".to_string(),
        ));
    }
    let replay_key = hex::encode(crypto::hmac::sha512(
        &[b"reg-identity:".as_slice(), &reg_proof_bytes].concat(),
    ));
    if !state.record_replay_token(&replay_key) {
        return Err(Error::Auth(
            "Replayed identity registration proof rejected".to_string(),
        ));
    }

    let username = payload.username.clone();
    let name = trimmed_name.to_string();
    let device_id_arg = normalized_device_id.to_string();
    let device_name = payload.device_name.clone();
    let node_id = payload.node_id.clone();
    let revocation_epoch = payload.revocation_epoch.max(1);
    let result = state
        .db_call(move |db| {
            db.create_identity_with_device(
                &username,
                &name,
                &root_pk_bytes,
                &device_id_arg,
                &device_pk_bytes,
                &device_kem_pk_bytes,
                device_name.as_deref(),
                node_id.as_deref(),
                &rev_pk_bytes,
                &rec_pk_bytes,
                sss_pk_bytes.as_deref(),
                revocation_epoch,
            )
        })
        .await?;

    let (identity_id, issued_device_id) = match result {
        IdentityRegistrationResult::Created {
            identity_id,
            device_id,
        } => (identity_id, device_id),
        IdentityRegistrationResult::UsernameConflict => {
            return Err(Error::Conflict("Username already registered".to_string()));
        }
    };

    let response = RegisterIdentityResponse {
        id: identity_id,
        device_id: issued_device_id,
    };
    Ok((StatusCode::CREATED, Protobuf(response)))
}

pub async fn update_identity_name(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse> {
    let auth = authenticate_device(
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
        UpdateIdentityNameRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;
    let trimmed_name = payload.name.trim();
    if trimmed_name.is_empty()
        || trimmed_name.chars().count() > 64
        || trimmed_name.chars().any(char::is_control)
    {
        return Err(Error::BadRequest(
            "Name must be 1-64 valid characters".to_string(),
        ));
    }

    let name = trimmed_name.to_string();
    let updated = state
        .db_call(move |db| db.update_identity_name(&identity_id, &name))
        .await?;
    if !updated {
        return Err(Error::NotFound);
    }

    Ok(StatusCode::NO_CONTENT)
}

#[derive(serde::Deserialize)]
pub struct VerifyKeyRequest {
    pub username: String,
    pub public_key: String,
    #[serde(default)]
    pub device_id: Option<String>,
}

#[derive(serde::Serialize)]
pub struct VerifyKeyResponse {
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_role: Option<String>,
    pub device_revoked: bool,
}

pub fn verify_internal_secret(
    state: &AppState,
    headers: &HeaderMap,
    remote: Option<Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    endpoint: &str,
) -> Result<()> {
    if let Some(expected_secret) = state.config.gate.internal_api_secret.as_deref() {
        let provided = headers
            .get("X-Internal-Secret")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !crypto::constant_time_eq(provided.as_bytes(), expected_secret.as_bytes()) {
            return Err(Error::Auth(
                "Invalid or missing internal API secret".to_string(),
            ));
        }
    } else if state.config.tls.enabled
        || !remote
            .is_some_and(|Extension(axum::extract::ConnectInfo(addr))| addr.ip().is_loopback())
    {
        return Err(Error::Auth(format!(
            "Internal API secret is required for {endpoint}"
        )));
    }
    Ok(())
}

/// Verifies whether `public_key` matches one of the stored recovery/revocation authority keys
/// (`revocation_authority_pk`, `recovery_authority_pk`, or `sss_recovery_pk`).
/// Never falls back to `root_public_key`.
pub async fn verify_identity_key(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    remote: Option<Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<VerifyKeyRequest>,
) -> Result<Json<VerifyKeyResponse>> {
    verify_internal_secret(&state, &headers, remote, "/identities/verify-key")?;

    let pk_bytes = hex::decode(&req.public_key)
        .map_err(|_| Error::BadRequest("Invalid public key hex".to_string()))?;
    crypto::HybridVerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| Error::BadRequest(format!("Invalid hybrid public key: {}", e)))?;

    let username = req.username.clone();
    let device_id_opt = req
        .device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let (stored, device_revoked) = state
        .db_call(move |db| {
            let rec = db.get_identity_record_by_username(&username)?;
            let revoked = match (&rec, &device_id_opt) {
                (Some(r), Some(did)) => db.is_device_revoked_or_conflicting(&r.id, did)?,
                _ => false,
            };
            Ok((rec, revoked))
        })
        .await?;

    let mut key_role = None;
    if let Some(rec) = stored {
        if rec
            .revocation_authority_pk
            .as_deref()
            .is_some_and(|pk| crypto::constant_time_eq(pk, &pk_bytes))
        {
            key_role = Some("revocation_key".to_string());
        } else if rec
            .recovery_authority_pk
            .as_deref()
            .is_some_and(|pk| crypto::constant_time_eq(pk, &pk_bytes))
        {
            key_role = Some("recovery_key".to_string());
        } else if rec
            .sss_recovery_pk
            .as_deref()
            .is_some_and(|pk| crypto::constant_time_eq(pk, &pk_bytes))
        {
            key_role = Some("sss_key".to_string());
        }
    }

    Ok(Json(VerifyKeyResponse {
        verified: key_role.is_some() && !device_revoked,
        key_role,
        device_revoked,
    }))
}

pub async fn rotate_revocation_key(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse> {
    let auth = authenticate_device(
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
        RotateRevocationKeyRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;

    let ts = parse_request_timestamp(&payload.timestamp)?;
    let now = Utc::now().timestamp();
    if (i128::from(now) - i128::from(ts)).abs() > 60 {
        return Err(Error::Auth("Rotation request expired".to_string()));
    }

    let id_lookup = auth.identity_id.clone();
    let rec = state
        .db_call(move |db| db.get_identity_record_by_id(&id_lookup))
        .await?
        .ok_or(Error::NotFound)?;

    let uid_trimmed = payload.user_id.trim();
    if uid_trimmed.is_empty() || uid_trimmed.len() > 128 || uid_trimmed.contains('|') {
        return Err(Error::BadRequest(
            "Rotation request user_id must be 1..=128 chars without '|'".to_string(),
        ));
    }

    if payload.old_epoch != rec.revocation_epoch
        || payload.new_epoch != payload.old_epoch.saturating_add(1)
    {
        return Err(Error::RevocationEpochStale {
            message: "Stale revocation epoch".to_string(),
            current_epoch: rec.revocation_epoch,
        });
    }

    let old_rev_pk = rec
        .revocation_authority_pk
        .ok_or_else(|| Error::BadRequest("Identity has no revocation authority key".to_string()))?;
    let signer_pk = match payload.signer_type.as_str() {
        "revocation_key" => old_rev_pk.clone(),
        "recovery_key" => rec.recovery_authority_pk.ok_or_else(|| {
            Error::BadRequest("Identity has no recovery authority key".to_string())
        })?,
        "sss_key" => rec
            .sss_recovery_pk
            .ok_or_else(|| Error::BadRequest("Identity has no SSS recovery key".to_string()))?,
        _ => {
            return Err(Error::BadRequest("Unsupported signer_type".to_string()));
        }
    };

    let new_rev_pk_bytes = hex::decode(payload.new_revocation_authority_pk.trim())
        .map_err(|_| Error::BadRequest("Invalid new_revocation_authority_pk hex".to_string()))?;
    crypto::HybridVerifyingKey::from_bytes(&new_rev_pk_bytes)
        .map_err(|e| Error::BadRequest(format!("Invalid new_revocation_authority_pk: {e}")))?;

    let sig_bytes = hex::decode(payload.signature.trim())
        .map_err(|_| Error::BadRequest("Invalid signature hex".to_string()))?;
    let canonical = format!(
        "REV_KEY_ROT|{}|{}|{}|{}|{}|{}|{}|{}",
        payload.user_id,
        payload.old_epoch,
        payload.new_epoch,
        hex::encode(&old_rev_pk),
        payload.new_revocation_authority_pk.trim(),
        payload.new_rev_salt_hex.trim(),
        payload.signer_type,
        payload.timestamp
    );
    if !verify_signature(&canonical, &signer_pk, &sig_bytes) {
        return Err(Error::Auth(
            "Invalid revocation rotation signature".to_string(),
        ));
    }

    let new_rev_salt = hex::decode(payload.new_rev_salt_hex.trim())
        .map_err(|_| Error::BadRequest("Invalid new_rev_salt_hex".to_string()))?;
    let rotation_blob = serde_json::to_vec(&serde_json::json!({
        "user_id": payload.user_id,
        "old_epoch": payload.old_epoch,
        "new_epoch": payload.new_epoch,
        "old_pk": old_rev_pk,
        "new_pk": new_rev_pk_bytes,
        "new_revocation_salt": new_rev_salt,
        "signer_type": payload.signer_type,
        "timestamp": payload.timestamp,
        "signature": sig_bytes,
    }))
    .map_err(|e| Error::Internal(format!("Failed to serialize rotation_blob: {e}")))?;

    let identity_id = auth.identity_id;
    let old_epoch = payload.old_epoch;
    let new_epoch = payload.new_epoch;
    let rotated = state
        .db_call(move |db| {
            db.rotate_revocation_key(
                &identity_id,
                old_epoch,
                new_epoch,
                &new_rev_pk_bytes,
                &rotation_blob,
            )
        })
        .await?;
    if !rotated {
        return Err(Error::RevocationEpochStale {
            message: "Stale revocation epoch".to_string(),
            current_epoch: rec.revocation_epoch,
        });
    }

    Ok(StatusCode::OK)
}

#[derive(serde::Deserialize, Default)]
pub struct RevocationRotationsQuery {
    #[serde(default)]
    pub after_epoch: u64,
}

/// `GET /identities/{identity_id}/revocation-rotations?after_epoch=E`
pub async fn get_revocation_rotations(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(target_identity_id): Path<String>,
    Query(query): Query<RevocationRotationsQuery>,
) -> Result<impl IntoResponse> {
    let auth = authenticate_device(
        &state,
        &client_cert,
        &headers,
        method.as_str(),
        uri.path(),
        &[],
        false,
    )
    .await?;

    if auth.identity_id != target_identity_id {
        let caller_id = auth.identity_id.clone();
        let target_check = target_identity_id.clone();
        let allowed = state
            .db_call(move |db| db.can_read_revocation_rotations(&caller_id, &target_check))
            .await?;
        if !allowed {
            return Err(Error::Auth(
                "Not authorized to view another identity's revocation rotations".to_string(),
            ));
        }
    }

    let after_epoch = query.after_epoch;
    let rows = state
        .db_call(move |db| db.get_revocation_rotations_after_epoch(&target_identity_id, after_epoch))
        .await?;
    let rotations = rows
        .into_iter()
        .map(|r| RevocationRotationRecord {
            identity_id: r.identity_id,
            old_epoch: r.old_epoch,
            new_epoch: r.new_epoch,
            rotation_blob: r.rotation_blob,
            created_at: r.created_at,
        })
        .collect();
    Ok(Protobuf(RevocationRotationsList { rotations }))
}

pub async fn register_sss_key(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse> {
    let auth = authenticate_device(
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
        RegisterSssKeyRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;

    let ts = parse_request_timestamp(&payload.timestamp)?;
    let now = Utc::now().timestamp();
    if (i128::from(now) - i128::from(ts)).abs() > 60 {
        return Err(Error::Auth("Request expired".to_string()));
    }

    let id_lookup = auth.identity_id.clone();
    let rec = state
        .db_call(move |db| db.get_identity_record_by_id(&id_lookup))
        .await?
        .ok_or(Error::NotFound)?;

    let uid_trimmed = payload.user_id.trim();
    if uid_trimmed.is_empty() || uid_trimmed.len() > 128 || uid_trimmed.contains('|') {
        return Err(Error::BadRequest(
            "SSS key registration user_id must be 1..=128 chars without '|'".to_string(),
        ));
    }

    if payload.epoch != rec.revocation_epoch {
        return Err(Error::RevocationEpochStale {
            message: "Stale revocation epoch".to_string(),
            current_epoch: rec.revocation_epoch,
        });
    }
    let rev_pk = rec
        .revocation_authority_pk
        .ok_or_else(|| Error::BadRequest("Identity has no revocation authority key".to_string()))?;

    let sss_pk_bytes = hex::decode(payload.sss_recovery_pk.trim())
        .map_err(|_| Error::BadRequest("Invalid sss_recovery_pk hex".to_string()))?;
    crypto::HybridVerifyingKey::from_bytes(&sss_pk_bytes)
        .map_err(|e| Error::BadRequest(format!("Invalid sss_recovery_pk: {e}")))?;

    let sig_bytes = hex::decode(payload.signature.trim())
        .map_err(|_| Error::BadRequest("Invalid signature hex".to_string()))?;
    let canonical = format!(
        "REGISTER_SSS_KEY|{}|{}|{}|{}",
        payload.user_id,
        payload.epoch,
        payload.sss_recovery_pk.trim(),
        payload.timestamp
    );
    if !verify_signature(&canonical, &rev_pk, &sig_bytes) {
        return Err(Error::Auth(
            "Invalid SSS key registration signature".to_string(),
        ));
    }

    let identity_id = auth.identity_id;
    state
        .db_call(move |db| db.set_sss_recovery_pk(&identity_id, &sss_pk_bytes))
        .await?;

    Ok(StatusCode::OK)
}

/// Validates a request signature using `SHA-512` body digest and Hybrid `Ed25519 + ML-DSA-87`.
///
/// Payload string to sign: `METHOD|PATH|TIMESTAMP|SHA512_BODY_HASH`
pub fn validate_request_signature(
    public_key_bytes: &[u8],
    method: &str,
    path: &str,
    timestamp: &str,
    body: &[u8],
    signature_hex: &str,
) -> Result<()> {
    // 1. Check timestamp drift (+/- 60 seconds) without i64 subtraction overflow
    let req_time = timestamp
        .parse::<i64>()
        .map_err(|_| Error::Auth("Invalid timestamp".to_string()))?;
    let now = Utc::now().timestamp();
    if (i128::from(now) - i128::from(req_time)).abs() > 60 {
        return Err(Error::Auth("Request expired".to_string()));
    }

    // 2. Parse Hybrid Public Key and Signature
    let public_key = crypto::HybridVerifyingKey::from_bytes(public_key_bytes)
        .map_err(|e| Error::Auth(format!("Invalid hybrid public key: {}", e)))?;

    let signature_bytes =
        hex::decode(signature_hex).map_err(|_| Error::Auth("Invalid signature hex".to_string()))?;
    let signature = crypto::HybridSignature::from_bytes(&signature_bytes)
        .map_err(|e| Error::Auth(format!("Invalid hybrid signature: {}", e)))?;

    // 3. Reconstruct signed data (METHOD|PATH|TIMESTAMP|SHA512_BODY_HASH)
    let body_hash_hex = hex::encode(crypto::hmac::sha512(body));

    let mut signed_data = String::with_capacity(
        method.len() + path.len() + timestamp.len() + body_hash_hex.len() + 4,
    );
    signed_data.push_str(method);
    signed_data.push('|');
    signed_data.push_str(path);
    signed_data.push('|');
    signed_data.push_str(timestamp);
    signed_data.push('|');
    signed_data.push_str(&body_hash_hex);

    // 4. Verify Hybrid `Ed25519 + ML-DSA-87` signature
    public_key
        .verify(signed_data.as_bytes(), &signature)
        .map_err(|_| Error::Auth("Signature verification failed".to_string()))?;

    Ok(())
}

#[derive(Clone, Debug)]
pub struct AuthenticatedDevice {
    pub identity_id: String,
    pub username: String,
    pub device_id: String,
    pub status: String,
}

/// Device-scoped authentication for Relay endpoints.
///
/// Verifies `X-Device-Id`, `X-Timestamp`, `X-Signature` against `devices.public_key`,
/// enforces `device.status == 'active'` (unless `allow_unacked_revoked && wipe_acked_at.is_none()`),
/// and verifies native mTLS `CN == username` and `OU == device_id` when mTLS is enabled.
pub async fn authenticate_device(
    state: &AppState,
    client_cert: &TlsVerifiedClientCert,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
    allow_unacked_revoked: bool,
) -> Result<AuthenticatedDevice> {
    let device_id = headers
        .get("X-Device-Id")
        .and_then(|h| h.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::Auth("Missing X-Device-Id".to_string()))?
        .to_string();

    let timestamp = headers
        .get("X-Timestamp")
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| Error::Auth("Missing X-Timestamp".to_string()))?;

    let signature = headers
        .get("X-Signature")
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| Error::Auth("Missing X-Signature".to_string()))?;

    let did_lookup = device_id.clone();
    let (device, identity) = state
        .db_call(move |db| db.get_device_auth_info(&did_lookup))
        .await?
        .ok_or_else(|| Error::Auth("Device not recognized".to_string()))?;

    if device.status != "active"
        && !(allow_unacked_revoked && device.status == "revoked" && device.wipe_acked_at.is_none())
    {
        return Err(Error::DeviceRevoked("Device has been revoked".to_string()));
    }

    if state.config.tls.enabled && state.config.gate.mtls_required {
        let verified = client_cert.0.as_ref().ok_or_else(|| {
            Error::Auth("Valid ML-DSA-87 mTLS client certificate required".to_string())
        })?;
        if verified.common_name.as_deref() != Some(identity.username.as_str()) {
            return Err(Error::Auth(
                "mTLS certificate CN does not match device account".to_string(),
            ));
        }
        if verified.device_id.as_deref() != Some(device.id.as_str()) {
            return Err(Error::Auth(
                "mTLS certificate OU does not match X-Device-Id".to_string(),
            ));
        }
    }

    validate_request_signature(&device.public_key, method, path, timestamp, body, signature)?;

    if !matches!(method, "GET" | "HEAD") {
        let sig_bytes =
            hex::decode(signature).map_err(|_| Error::Auth("Invalid signature hex".to_string()))?;
        let mut replay_hasher = Sha512::new();
        replay_hasher.update(b"http-auth:");
        replay_hasher.update(method.as_bytes());
        replay_hasher.update(b"|");
        replay_hasher.update(path.as_bytes());
        replay_hasher.update(b"|");
        replay_hasher.update(device.id.as_bytes());
        replay_hasher.update(b"|");
        replay_hasher.update(&sig_bytes);
        let replay_key = hex::encode(replay_hasher.finalize());
        if !state.record_replay_token(&replay_key) {
            return Err(Error::Auth(
                "Replayed request signature rejected".to_string(),
            ));
        }
    }

    if device.status == "active" {
        let did_touch = device.id.clone();
        let _ = state
            .db_call(move |db| db.touch_device_last_active(&did_touch))
            .await;
    }

    Ok(AuthenticatedDevice {
        identity_id: identity.id,
        username: identity.username,
        device_id: device.id,
        status: device.status,
    })
}

fn verify_pow(username: &str, nonce: u64, difficulty: u32) -> Result<()> {
    let mut hasher = Sha512::new();
    hasher.update(username.as_bytes());
    hasher.update(nonce.to_be_bytes());
    let result: [u8; 64] = hasher.finalize().into();

    if !crypto::pow::check_difficulty_512(&result, difficulty) {
        return Err(Error::BadRequest("Insufficient Proof-of-Work".to_string()));
    }

    Ok(())
}

pub fn verify_signature(message: &str, public_key_bytes: &[u8], signature_bytes: &[u8]) -> bool {
    let Ok(public_key) = crypto::HybridVerifyingKey::from_bytes(public_key_bytes) else {
        return false;
    };
    let Ok(signature) = crypto::HybridSignature::from_bytes(signature_bytes) else {
        return false;
    };
    public_key.verify(message.as_bytes(), &signature).is_ok()
}
