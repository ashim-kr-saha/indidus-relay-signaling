use crate::{
    Error, Result,
    proto::Protobuf,
    server::{AppState, TlsVerifiedClientCert},
};
use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
};
use chrono::Utc;
use indidus_relay_proto::signaling::{
    RegisterIdentityRequest, RegisterIdentityResponse, UpdateIdentityNameRequest,
};
use prost::Message;
use sha2::{Digest, Sha512};
use std::sync::Arc;

pub async fn register_identity(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    _headers: HeaderMap,
    _method: Method,
    _uri: Uri,
    Protobuf(payload): Protobuf<RegisterIdentityRequest>,
) -> Result<impl IntoResponse> {
    // 0. Verify native TLS mTLS client certificate (ML-DSA-87 via WebPkiClientVerifier).
    // Spoofable proxy headers (such as X-Client-Cert-Verified) are intentionally never trusted.
    if state.config.gate.mtls_required {
        let verified = client_cert.0.ok_or_else(|| {
            Error::Auth("Valid ML-DSA-87 client certificate required for registration".to_string())
        })?;
        if verified.common_name.as_deref() != Some(payload.username.as_str()) {
            return Err(Error::Auth(
                "mTLS certificate subject does not match registered username".to_string(),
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

    // 2. Decode and validate Hybrid `Ed25519 + ML-DSA-87` Verifying Key (2,625 bytes)
    let public_key_bytes = hex::decode(&payload.root_public_key)
        .map_err(|_| Error::BadRequest("Invalid public key hex".to_string()))?;

    crypto::HybridVerifyingKey::from_bytes(&public_key_bytes).map_err(|e| {
        Error::BadRequest(format!(
            "Invalid hybrid Ed25519+ML-DSA-87 root public key: {}",
            e
        ))
    })?;

    let trimmed_name = payload.name.trim();
    if trimmed_name.is_empty()
        || trimmed_name.chars().count() > 64
        || trimmed_name.chars().any(char::is_control)
    {
        return Err(Error::BadRequest(
            "Name must be 1-64 valid characters".to_string(),
        ));
    }

    let username = payload.username.clone();
    let name = trimmed_name.to_string();
    let pk = public_key_bytes.clone();
    let identity_id = state
        .db_call(move |db| db.create_identity_with_primary_device(&username, &name, &pk))
        .await?;

    let response = RegisterIdentityResponse { id: identity_id };
    Ok((StatusCode::CREATED, Protobuf(response)))
}

pub async fn update_identity_name(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse> {
    let identity_id =
        authenticate_identity(&state, &headers, method.as_str(), uri.path(), &body).await?;

    let payload = UpdateIdentityNameRequest::decode(body)
        .map_err(|e| Error::BadRequest(e.to_string()))?;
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
}

#[derive(serde::Serialize)]
pub struct VerifyKeyResponse {
    pub verified: bool,
}

/// Verifies whether `public_key` matches the stored root identity public key for `username`.
///
/// Used by `indidus-gate` during `/ca/recover`. Requires `X-Internal-Secret` when configured
/// (or always when TLS is enabled), and otherwise restricts unconfigured access to local loopback.
pub async fn verify_identity_key(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    remote: Option<Extension<axum::extract::ConnectInfo<std::net::SocketAddr>>>,
    Json(req): Json<VerifyKeyRequest>,
) -> Result<Json<VerifyKeyResponse>> {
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
        return Err(Error::Auth(
            "Internal API secret is required for /identities/verify-key".to_string(),
        ));
    }

    let pk_bytes = hex::decode(&req.public_key)
        .map_err(|_| Error::BadRequest("Invalid public key hex".to_string()))?;
    crypto::HybridVerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| Error::BadRequest(format!("Invalid hybrid public key: {}", e)))?;

    let username = req.username.clone();
    let stored = state
        .db_call(move |db| db.get_identity_by_username(&username))
        .await?;

    let verified = stored
        .map(|(_, root_pk)| crypto::constant_time_eq(&root_pk, &pk_bytes))
        .unwrap_or(false);

    Ok(Json(VerifyKeyResponse { verified }))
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

/// Helper for identity-authenticated endpoints.
///
/// Returns identity_id if successful.
pub async fn authenticate_identity(
    state: &AppState,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<String> {
    let identity_id = headers
        .get("X-Identity")
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| Error::Auth("Missing X-Identity".to_string()))?;

    let timestamp = headers
        .get("X-Timestamp")
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| Error::Auth("Missing X-Timestamp".to_string()))?;

    let signature = headers
        .get("X-Signature")
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| Error::Auth("Missing X-Signature".to_string()))?;

    let device_pk_hex = headers
        .get("X-Public-Key")
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| Error::Auth("Missing X-Public-Key".to_string()))?;

    let device_pk_bytes = hex::decode(device_pk_hex)
        .map_err(|_| Error::BadRequest("Invalid public key hex".to_string()))?;

    // 1. Verify signature
    validate_request_signature(&device_pk_bytes, method, path, timestamp, body, signature)?;

    // 1b. Canonical replay protection on state-mutating requests (decoded signature bytes + context)
    if !matches!(method, "GET" | "HEAD") {
        let sig_bytes =
            hex::decode(signature).map_err(|_| Error::Auth("Invalid signature hex".to_string()))?;
        let mut replay_hasher = Sha512::new();
        replay_hasher.update(b"http-auth:");
        replay_hasher.update(method.as_bytes());
        replay_hasher.update(b"|");
        replay_hasher.update(path.as_bytes());
        replay_hasher.update(b"|");
        replay_hasher.update(identity_id.as_bytes());
        replay_hasher.update(b"|");
        replay_hasher.update(&sig_bytes);
        let replay_key = hex::encode(replay_hasher.finalize());
        if !state.record_replay_token(&replay_key) {
            return Err(Error::Auth(
                "Replayed request signature rejected".to_string(),
            ));
        }
    }

    // 2. Check if device key belongs to identity
    let pk = device_pk_bytes.clone();
    let info = state
        .db_call(move |db| db.get_identity_by_public_key(&pk))
        .await?
        .ok_or_else(|| Error::Auth("Device not recognized".to_string()))?;

    if info.username != identity_id {
        return Err(Error::Auth("Identity mismatch".to_string()));
    }

    Ok(info.id)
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
