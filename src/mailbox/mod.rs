use crate::{Error, Result, proto::Protobuf, server::AppState};
use axum::{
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
    let identity_id =
        crate::auth::authenticate_identity(&state, &headers, method.as_str(), uri.path(), &body)
            .await?;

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
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(device_id): Path<String>,
) -> Result<impl IntoResponse> {
    let identity_id =
        crate::auth::authenticate_identity(&state, &headers, method.as_str(), uri.path(), &[])
            .await?;

    let d_id_check = device_id.clone();
    let owner_matches = state
        .db_call(move |db| {
            Ok(db
                .get_device_by_id(&d_id_check)?
                .is_some_and(|d| d.user_id == identity_id))
        })
        .await?;
    if !owner_matches {
        return Err(Error::Auth(
            "Not authorized to access this device mailbox".to_string(),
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
            .db_call(move |db| db.delete_mailbox_messages(&d_id_del, &ids))
            .await?;
    }
    Ok(Protobuf(response))
}
