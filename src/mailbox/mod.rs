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
use indidus_relay_proto::signaling::{MailboxEnqueueRequest, MailboxEntry, MailboxResponse};
use prost::Message;
use std::sync::Arc;

pub async fn enqueue_message(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Result<impl IntoResponse> {
    if body.len() > 1024 * 1024 {
        return Err(Error::BadRequest(
            "Mailbox message too large (max 1MB)".to_string(),
        ));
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

    let payload =
        MailboxEnqueueRequest::decode(body).map_err(|e| Error::BadRequest(e.to_string()))?;

    let sender_id = identity_id.clone();
    let t_id = payload.target_device_id.clone();
    let authorized = state
        .db_call(move |db| db.is_identity_authorized_to_message_device(&sender_id, &t_id))
        .await
        .unwrap_or(false);
    if !authorized {
        return Err(Error::Auth(
            "Not authorized to enqueue messages for target device".to_string(),
        ));
    }

    let t_id = payload.target_device_id.clone();
    let data = payload.payload.clone();
    state
        .db_call(move |db| db.enqueue_mailbox_message(&t_id, &data))
        .await?;

    Ok(StatusCode::CREATED)
}

pub async fn get_mailbox(
    State(state): State<Arc<AppState>>,
    Extension(client_cert): Extension<TlsVerifiedClientCert>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(device_id): Path<String>,
) -> Result<impl IntoResponse> {
    let auth = crate::auth::authenticate_device(
        &state,
        &client_cert,
        &headers,
        method.as_str(),
        uri.path(),
        &[],
        true,
    )
    .await?;

    if auth.device_id != device_id {
        return Err(Error::Auth(
            "Not authorized to access another device mailbox".to_string(),
        ));
    }

    let d_id = device_id.clone();
    let messages = state
        .db_call(move |db| db.peek_mailbox_messages(&d_id))
        .await?;

    let ids: Vec<String> = messages.iter().map(|m| m.id.clone()).collect();
    let entries = messages
        .into_iter()
        .map(|m| MailboxEntry {
            id: m.id,
            payload: m.payload,
            created_at: m.created_at,
        })
        .collect();

    let response = MailboxResponse { messages: entries };
    if !ids.is_empty() {
        let d_id_del = device_id.clone();
        state
            .db_call(move |db| db.delete_non_wipe_mailbox_messages(&d_id_del, &ids))
            .await?;
    }
    Ok(Protobuf(response))
}
