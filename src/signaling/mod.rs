use crate::server::AppState;
use axum::{
    extract::{
        State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    http::HeaderMap,
    response::IntoResponse,
};
use futures::{SinkExt, StreamExt};
use indidus_relay_proto::signaling::{
    Answer, Candidate, CollectionChangeKind, CollectionChangedPush, ErrorMessage, InitSuccess,
    MailboxPush, Offer, PeerPresencePush, SignalingMessage, signaling_message::Content,
};
use prost::Message as _;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

pub struct OutboundFrame {
    pub msg: SignalingMessage,
    pub delivered: Option<oneshot::Sender<bool>>,
}

impl OutboundFrame {
    pub(crate) fn fire_and_forget(msg: SignalingMessage) -> Self {
        Self {
            msg,
            delivered: None,
        }
    }
}

pub async fn signaling_handler(
    ws: WebSocketUpgrade,
    _headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    ws.on_upgrade(|socket| handle_socket(socket, state))
}

async fn handle_socket(socket: WebSocket, state: Arc<AppState>) {
    let (mut sender, mut receiver) = socket.split();
    let (tx, mut rx) = mpsc::channel::<OutboundFrame>(100);

    // Send task: encode, send, and flush before signaling delivery confirmation
    let send_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            let mut buf = Vec::new();
            let ok = frame.msg.encode(&mut buf).is_ok()
                && sender.send(Message::Binary(buf.into())).await.is_ok()
                && sender.flush().await.is_ok();
            if let Some(ack) = frame.delivered {
                let _ = ack.send(ok);
            }
            if !ok {
                break;
            }
        }
    });

    let mut current_device_id: Option<String> = None;
    let mut current_identity_id: Option<String> = None;

    while let Some(Ok(msg)) = receiver.next().await {
        let sig_msg: SignalingMessage = match msg {
            Message::Binary(bin) => match SignalingMessage::decode(bin) {
                Ok(m) => m,
                Err(_) => continue,
            },
            _ => continue,
        };

        if let Some(content) = sig_msg.content {
            handle_signaling_message(
                &state,
                content,
                &tx,
                &mut current_device_id,
                &mut current_identity_id,
                0,
            )
            .await;
        }
    }

    // Cleanup: only remove if this socket is still the active sender for device_id
    if let Some(device_id) = current_device_id {
        let removed = state
            .peers
            .remove_if(&device_id, |_, active_tx| active_tx.same_channel(&tx))
            .is_some();
        if removed
            && let Some(identity_id) = current_identity_id
            && let Ok(siblings) = state
                .db_call(move |db| db.get_active_device_ids_by_identity(&identity_id))
                .await
        {
            let push = SignalingMessage {
                content: Some(Content::PeerPresencePush(PeerPresencePush {
                    device_id: device_id.clone(),
                    online: false,
                    last_active: chrono::Utc::now().to_rfc3339(),
                    node_id: None,
                })),
            };
            for sibling_id in siblings {
                if sibling_id != device_id
                    && let Some(sibling_tx) = state.peers.get(&sibling_id).map(|e| e.value().clone())
                {
                    let _ = sibling_tx
                        .send(OutboundFrame::fire_and_forget(push.clone()))
                        .await;
                }
            }
        }
        tracing::info!("Device {} disconnected from signaling", device_id);
    }
    send_task.abort();
}

const MAX_BATCH_ITEMS: usize = 64;

#[async_recursion::async_recursion]
async fn handle_signaling_message(
    state: &Arc<AppState>,
    content: Content,
    tx: &mpsc::Sender<OutboundFrame>,
    current_device_id: &mut Option<String>,
    current_identity_id: &mut Option<String>,
    batch_depth: u8,
) {
    match content {
        Content::Init(init) => {
            // 1. Capacity Check: Prevent memory exhaustion
            let max_peers = state
                .config
                .rate_limit
                .max_concurrent_connections
                .unwrap_or(50_000);
            if state.peers.len() >= max_peers && !state.peers.contains_key(&init.device_id) {
                let _ = tx
                    .send(OutboundFrame::fire_and_forget(SignalingMessage {
                        content: Some(Content::ErrorMessage(ErrorMessage {
                            message: "Server at maximum capacity. Please retry later.".to_string(),
                        })),
                    }))
                    .await;
                return;
            }

            // 2. Admission Control: Prevent CPU saturation during reconnection spikes
            let handshake_timeout = std::time::Duration::from_secs(5);
            let _permit =
                match tokio::time::timeout(handshake_timeout, state.handshake_semaphore.acquire())
                    .await
                {
                    Ok(Ok(p)) => p,
                    _ => {
                        tracing::warn!(
                            "Handshake timeout or throttle active for {}",
                            init.device_id
                        );
                        let _ = tx
                            .send(OutboundFrame::fire_and_forget(SignalingMessage {
                                content: Some(Content::ErrorMessage(ErrorMessage {
                                    message: "Server busy. Please backoff and retry.".to_string(),
                                })),
                            }))
                            .await;
                        return;
                    }
                };

            let d_id = init.device_id.clone();
            let device = match state.db_call(move |db| db.get_device_by_id(&d_id)).await {
                Ok(Some(d)) => d,
                _ => {
                    let _ = tx
                        .send(OutboundFrame::fire_and_forget(SignalingMessage {
                            content: Some(Content::ErrorMessage(ErrorMessage {
                                message: "Device not recognized".to_string(),
                            })),
                        }))
                        .await;
                    return;
                }
            };

            if device.status != "active" {
                let _ = tx
                    .send(OutboundFrame::fire_and_forget(SignalingMessage {
                        content: Some(Content::ErrorMessage(ErrorMessage {
                            message: "DeviceRevoked".to_string(),
                        })),
                    }))
                    .await;
                return;
            }

            if device.user_id != init.identity_id {
                let _ = tx
                    .send(OutboundFrame::fire_and_forget(SignalingMessage {
                        content: Some(Content::ErrorMessage(ErrorMessage {
                            message: "Identity mismatch".to_string(),
                        })),
                    }))
                    .await;
                return;
            }

            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let ts_valid = (i128::from(now_ts) - i128::from(init.timestamp)).abs() <= 60;
            let id_hash_hex = hex::encode(crypto::hmac::sha512(init.identity_id.as_bytes()));
            let ffi_msg = format!(
                "WS_INIT|{}|{}|{}",
                init.device_id, init.timestamp, id_hash_hex
            );
            let sig_bytes = hex::decode(&init.signature).unwrap_or_default();
            let pub_key_hex = device.public_key.clone();
            let replay_bytes = sig_bytes.clone();

            // CPU Intensive Signature Verification with timeout
            let sig_verified = match tokio::time::timeout(
                handshake_timeout,
                tokio::task::spawn_blocking(move || {
                    ts_valid && crate::auth::verify_signature(&ffi_msg, &pub_key_hex, &sig_bytes)
                }),
            )
            .await
            {
                Ok(Ok(v)) => v,
                _ => false,
            };

            let ws_replay_key = hex::encode(crypto::hmac::sha512(
                &[
                    b"ws-init:".as_slice(),
                    init.device_id.as_bytes(),
                    b":",
                    replay_bytes.as_slice(),
                ]
                .concat(),
            ));

            if sig_verified && state.record_replay_token(&ws_replay_key) {
                *current_device_id = Some(init.device_id.clone());
                *current_identity_id = Some(device.user_id.clone());
                state.peers.insert(init.device_id.clone(), tx.clone());
                tracing::info!("Device {} registered for signaling", init.device_id);

                let _ = tx
                    .send(OutboundFrame::fire_and_forget(SignalingMessage {
                        content: Some(Content::InitSuccess(InitSuccess {})),
                    }))
                    .await;

                // Notify active sibling devices that this peer is now online
                let state_presence = Arc::clone(state);
                let did_presence = init.device_id.clone();
                let iid_presence = device.user_id.clone();
                let node_id_presence = device.node_id.clone();
                tokio::spawn(async move {
                    if let Ok(siblings) = state_presence
                        .db_call(move |db| db.get_active_device_ids_by_identity(&iid_presence))
                        .await
                    {
                        let push = SignalingMessage {
                            content: Some(Content::PeerPresencePush(PeerPresencePush {
                                device_id: did_presence.clone(),
                                online: true,
                                last_active: chrono::Utc::now().to_rfc3339(),
                                node_id: node_id_presence,
                            })),
                        };
                        for sibling_id in siblings {
                            if sibling_id != did_presence
                                && let Some(sibling_tx) = state_presence.peers.get(&sibling_id)
                            {
                                let _ = sibling_tx
                                    .send(OutboundFrame::fire_and_forget(push.clone()))
                                    .await;
                            }
                        }
                    }
                });

                let state_clone = Arc::clone(state);
                let d_id = init.device_id.clone();
                let tx_clone = tx.clone();
                tokio::spawn(async move {
                    let d_id_peek = d_id.clone();
                    if let Ok(messages) = state_clone
                        .db_call(move |db| db.peek_mailbox_messages(&d_id_peek))
                        .await
                        && !messages.is_empty()
                    {
                        let ids: Vec<String> = messages.iter().map(|m| m.id.clone()).collect();
                        let batch = messages
                            .into_iter()
                            .map(|msg| SignalingMessage {
                                content: Some(Content::MailboxPush(MailboxPush {
                                    payload: msg.payload,
                                })),
                            })
                            .collect();

                        let (ack_tx, ack_rx) = oneshot::channel();
                        let frame = OutboundFrame {
                            msg: SignalingMessage {
                                content: Some(Content::Batch(
                                    indidus_relay_proto::signaling::Batch { messages: batch },
                                )),
                            },
                            delivered: Some(ack_tx),
                        };

                        if tx_clone.send(frame).await.is_ok() && matches!(ack_rx.await, Ok(true)) {
                            if let Err(e) = state_clone
                                .db_call(move |db| db.delete_non_wipe_mailbox_messages(&d_id, &ids))
                                .await
                            {
                                tracing::error!("Failed to delete delivered mailbox messages: {e}");
                            }
                        } else {
                            tracing::warn!(
                                "Mailbox drain failed before WebSocket flush for {}; preserving messages",
                                d_id
                            );
                        }
                    }
                });
            } else {
                let _ = tx
                    .send(OutboundFrame::fire_and_forget(SignalingMessage {
                        content: Some(Content::ErrorMessage(ErrorMessage {
                            message: "Invalid signature or device key".to_string(),
                        })),
                    }))
                    .await;
            }
        }
        Content::Offer(offer) => {
            if let Some(from_id) = current_device_id {
                let f_id = from_id.clone();
                let t_id = offer.target_device_id.clone();
                let authorized = state
                    .db_call(move |db| db.is_authorized_to_message(&f_id, &t_id))
                    .await
                    .unwrap_or(false);

                if authorized {
                    route_message(
                        state,
                        &offer.target_device_id,
                        SignalingMessage {
                            content: Some(Content::Offer(Offer {
                                target_device_id: offer.target_device_id.clone(),
                                sdp: offer.sdp,
                                from_device_id: Some(from_id.clone()),
                            })),
                        },
                    )
                    .await;
                }
            }
        }
        Content::Answer(answer) => {
            if let Some(from_id) = current_device_id {
                let f_id = from_id.clone();
                let t_id = answer.target_device_id.clone();
                let authorized = state
                    .db_call(move |db| db.is_authorized_to_message(&f_id, &t_id))
                    .await
                    .unwrap_or(false);

                if authorized {
                    route_message(
                        state,
                        &answer.target_device_id,
                        SignalingMessage {
                            content: Some(Content::Answer(Answer {
                                target_device_id: answer.target_device_id.clone(),
                                sdp: answer.sdp,
                                from_device_id: Some(from_id.clone()),
                            })),
                        },
                    )
                    .await;
                }
            }
        }
        Content::Candidate(candidate) => {
            if let Some(from_id) = current_device_id {
                let f_id = from_id.clone();
                let t_id = candidate.target_device_id.clone();
                let authorized = state
                    .db_call(move |db| db.is_authorized_to_message(&f_id, &t_id))
                    .await
                    .unwrap_or(false);

                if authorized {
                    route_message(
                        state,
                        &candidate.target_device_id,
                        SignalingMessage {
                            content: Some(Content::Candidate(Candidate {
                                target_device_id: candidate.target_device_id.clone(),
                                candidate: candidate.candidate,
                                from_device_id: Some(from_id.clone()),
                            })),
                        },
                    )
                    .await;
                }
            }
        }
        Content::Batch(batch) => {
            if batch_depth >= 1 || batch.messages.len() > MAX_BATCH_ITEMS {
                let _ = tx
                    .send(OutboundFrame::fire_and_forget(SignalingMessage {
                        content: Some(Content::ErrorMessage(ErrorMessage {
                            message: "Batch nesting or size limit exceeded".to_string(),
                        })),
                    }))
                    .await;
                return;
            }
            for msg in batch.messages {
                if let Some(content) = msg.content {
                    handle_signaling_message(
                        state,
                        content,
                        tx,
                        current_device_id,
                        current_identity_id,
                        batch_depth + 1,
                    )
                    .await;
                }
            }
        }
        _ => {}
    }
}

pub async fn broadcast_collection_change_to_devices(
    state: &Arc<AppState>,
    device_ids: &[String],
    collection_id: &str,
    epoch: u64,
    seq: u64,
    rotation_generation: u64,
    kind: CollectionChangeKind,
) {
    let push = SignalingMessage {
        content: Some(Content::CollectionChangedPush(CollectionChangedPush {
            collection_id: collection_id.to_string(),
            epoch,
            seq,
            rotation_generation,
            kind: kind as i32,
        })),
    };
    for device_id in device_ids {
        if let Some(tx) = state.peers.get(device_id).map(|e| e.value().clone()) {
            let _ = tx.send(OutboundFrame::fire_and_forget(push.clone())).await;
        }
    }
}

pub async fn broadcast_collection_change(
    state: &Arc<AppState>,
    collection_id: &str,
    epoch: u64,
    seq: u64,
    rotation_generation: u64,
    kind: CollectionChangeKind,
) {
    let cid = collection_id.to_string();
    if let Ok(device_ids) = state
        .db_call(move |db| db.get_collection_active_device_ids(&cid))
        .await
    {
        broadcast_collection_change_to_devices(
            state,
            &device_ids,
            collection_id,
            epoch,
            seq,
            rotation_generation,
            kind,
        )
        .await;
    }
}

pub async fn route_message(state: &Arc<AppState>, target_id: &str, msg: SignalingMessage) {
    let tx = state.peers.get(target_id).map(|r| r.value().clone());

    let fallback_msg = if let Some(tx) = tx {
        let (ack_tx, ack_rx) = oneshot::channel();
        let frame = OutboundFrame {
            msg: msg.clone(),
            delivered: Some(ack_tx),
        };
        match tx.send(frame).await {
            Ok(()) if matches!(ack_rx.await, Ok(true)) => None,
            Ok(()) => {
                tracing::warn!(
                    "Peer {} socket closed before flush; falling back to mailbox",
                    target_id
                );
                state
                    .peers
                    .remove_if(target_id, |_, active| active.same_channel(&tx));
                Some(msg)
            }
            Err(send_err) => {
                tracing::warn!(
                    "Peer {} channel closed during route_message; falling back to mailbox",
                    target_id
                );
                state
                    .peers
                    .remove_if(target_id, |_, active| active.same_channel(&tx));
                Some(send_err.0.msg)
            }
        }
    } else {
        tracing::warn!(
            "Target device {} not found for signaling, enqueuing to mailbox",
            target_id
        );
        Some(msg)
    };

    if let Some(msg_to_store) = fallback_msg {
        let mut payload = Vec::new();
        if let Err(e) = msg_to_store.encode(&mut payload) {
            tracing::error!("Failed to encode signaling message for mailbox: {e}");
            return;
        }
        let state_clone = Arc::clone(state);
        let t_id = target_id.to_string();
        if let Err(e) = state_clone
            .db_call(move |db| db.enqueue_mailbox_message(&t_id, &payload))
            .await
        {
            tracing::error!("Failed to enqueue mailbox message for {}: {e}", target_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[tokio::test]
    async fn test_route_message_falls_back_to_mailbox_when_peer_channel_closed() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        let mut cfg = Config::default();
        cfg.database.path = tmp.path().to_string_lossy().to_string();
        let state = Arc::new(AppState::new(cfg).unwrap());

        state
            .db
            .create_identity_with_primary_device("bob", "Bob", b"pk_bob")
            .unwrap();
        let device_id: String = {
            let db_clone = state.db.clone();
            // Peek via peek_mailbox_messages isn't enough; query device via register or direct sqlite
            let conn = rusqlite::Connection::open(tmp.path()).unwrap();
            let id: String = conn
                .query_row("SELECT id FROM devices LIMIT 1", [], |r| r.get(0))
                .unwrap();
            drop(db_clone);
            id
        };

        // Insert a closed sender channel for the target peer
        let (tx, rx) = mpsc::channel::<OutboundFrame>(1);
        drop(rx);
        state.peers.insert(device_id.clone(), tx);

        let msg = SignalingMessage {
            content: Some(Content::Offer(Offer {
                target_device_id: device_id.clone(),
                sdp: "v=0".to_string(),
                from_device_id: Some("sender-1".to_string()),
            })),
        };
        route_message(&state, &device_id, msg).await;

        assert!(!state.peers.contains_key(&device_id));
        let queued = state.db.peek_mailbox_messages(&device_id).unwrap();
        assert_eq!(queued.len(), 1);
    }
}
