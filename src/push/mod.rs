use crate::{Result, server::AppState};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, Method, Uri},
    response::sse::{Event, KeepAlive, Sse},
};
use base64::prelude::*;
use futures::stream::{self, Stream};
use indidus_relay_proto::signaling::{MailboxEntry, MailboxResponse};
use prost::Message;
use std::sync::Arc;
use std::{convert::Infallible, time::Duration};

pub async fn push_stream(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    method: Method,
    uri: Uri,
    Path(device_id): Path<String>,
) -> Result<Sse<impl Stream<Item = std::result::Result<Event, Infallible>>>> {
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
        return Err(crate::Error::Auth(
            "Not authorized to subscribe to this device push stream".to_string(),
        ));
    }

    let stream = stream::unfold((state, device_id), |(state, device_id)| async move {
        loop {
            let d_id = device_id.clone();
            if let Ok(messages) = state
                .db_call(move |db| db.peek_mailbox_messages(&d_id))
                .await
                && !messages.is_empty()
            {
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
                let mut buf = Vec::new();
                if let Err(e) = response.encode(&mut buf) {
                    tracing::error!("Failed to encode mailbox push response: {e}");
                    return None;
                }
                let d_id_del = device_id.clone();
                if let Err(e) = state
                    .db_call(move |db| db.delete_mailbox_messages(&d_id_del, &ids))
                    .await
                {
                    tracing::error!("Failed to delete pushed mailbox messages: {e}");
                }
                let b64 = BASE64_STANDARD.encode(buf);

                let event = Event::default().data(b64).event("mailbox_update");

                return Some((Ok(event), (state, device_id)));
            }

            // Wait before next poll
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}
