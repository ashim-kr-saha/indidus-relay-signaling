use crate::{
    Result,
    proto::Protobuf,
    server::{AppState, TlsVerifiedClientCert},
};
use axum::{
    Extension,
    extract::State,
    http::{HeaderMap, Method, Uri},
    response::IntoResponse,
};
use indidus_relay_proto::signaling::{AuditLog, AuditLogsList};
use std::sync::Arc;

pub async fn get_audit_logs(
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
    let identity_id = auth.identity_id;

    let id = identity_id.clone();
    let logs = state.db_call(move |db| db.get_audit_logs(&id)).await?;

    let entries = logs
        .into_iter()
        .map(|l| AuditLog {
            id: l.id,
            event_type: l.event_type,
            metadata: l.metadata,
            created_at: l.created_at,
        })
        .collect();

    Ok(Protobuf(AuditLogsList { logs: entries }))
}
