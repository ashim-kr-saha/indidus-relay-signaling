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
use chrono::{Duration, Utc};
use std::sync::Arc;

pub async fn upload_share(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Result<impl IntoResponse> {
    // Enforce 10MB limit
    if body.len() > 10 * 1024 * 1024 {
        return Err(Error::BadRequest("Share too large (max 10MB)".to_string()));
    }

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

    let ttl_seconds = headers
        .get("X-Share-TTL")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());

    let max_views = headers
        .get("X-Share-Views")
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.parse::<i32>().ok());

    let expires_at = ttl_seconds
        .map(|s| Utc::now() + Duration::seconds(s as i64))
        .or_else(|| Some(Utc::now() + Duration::seconds(state.config.relay.default_ttl as i64)));

    let id_clone = identity_id.clone();
    let id = state
        .db_call(move |db| db.create_share(&body, Some(&id_clone), expires_at, max_views))
        .await?;

    let response = indidus_relay_proto::relay::UploadResponse { id };
    Ok((StatusCode::CREATED, Protobuf(response)))
}

pub async fn download_share(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse> {
    let s_id = id.clone();
    let payload = state
        .db_call(move |db| db.get_and_consume_share(&s_id))
        .await?
        .ok_or_else(|| Error::NotFound)?;

    Ok(payload)
}

pub async fn acknowledge_share(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(id): Path<String>,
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

    let s_id = id.clone();
    let share = state
        .db_call(move |db| db.get_share(&s_id))
        .await?
        .ok_or_else(|| Error::NotFound)?;

    if share.owner_identity_id.as_deref() != Some(identity_id.as_str()) {
        return Err(Error::Auth(
            "Not authorized to acknowledge/delete this share".to_string(),
        ));
    }

    let s_id = id.clone();
    state.db_call(move |db| db.delete_share(&s_id)).await?;

    Ok(StatusCode::OK)
}

pub async fn revoke_share(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(id): Path<String>,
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

    let s_id = id.clone();
    let share = state
        .db_call(move |db| db.get_share(&s_id))
        .await?
        .ok_or_else(|| Error::NotFound)?;

    if share.owner_identity_id.as_deref() != Some(identity_id.as_str()) {
        return Err(Error::Auth(
            "Not authorized to revoke this share".to_string(),
        ));
    }

    let s_id = id.clone();
    state.db_call(move |db| db.delete_share(&s_id)).await?;

    Ok(StatusCode::NO_CONTENT)
}
