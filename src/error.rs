use crate::proto::Protobuf;
use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
};
use indidus_relay_proto::signaling::ErrorResponse;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Database error: {0}")]
    Db(#[from] rusqlite::Error),

    #[error("Auth error: {0}")]
    Auth(String),

    #[error("Device revoked: {0}")]
    DeviceRevoked(String),

    #[error("Forbidden: {0}")]
    Forbidden(String),

    #[error("Conflict: {0}")]
    Conflict(String),

    #[error("Epoch stale: {message}")]
    EpochStale {
        message: String,
        current_epoch: u64,
        current_through_seq: u64,
        rotation_generation: u64,
    },

    #[error("CAS conflict: {message}")]
    CasConflict {
        message: String,
        current_epoch: u64,
        current_through_seq: u64,
        rotation_generation: u64,
    },

    #[error("Revocation epoch stale: {message}")]
    RevocationEpochStale {
        message: String,
        current_epoch: u64,
    },

    #[error("Too many requests: {0}")]
    TooManyRequests(String),

    #[error("Internal error: {0}")]
    Internal(String),

    #[error("Not found")]
    NotFound,

    #[error("Bad request: {0}")]
    BadRequest(String),
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, body) = match self {
            Error::Db(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                ErrorResponse {
                    message: e.to_string(),
                    ..Default::default()
                },
            ),
            Error::Auth(e) => (
                StatusCode::UNAUTHORIZED,
                ErrorResponse {
                    message: e,
                    ..Default::default()
                },
            ),
            Error::DeviceRevoked(e) => (
                StatusCode::FORBIDDEN,
                ErrorResponse {
                    message: e,
                    code: Some("DEVICE_REVOKED".to_string()),
                    ..Default::default()
                },
            ),
            Error::Forbidden(e) => (
                StatusCode::FORBIDDEN,
                ErrorResponse {
                    message: e,
                    code: Some("FORBIDDEN".to_string()),
                    ..Default::default()
                },
            ),
            Error::Conflict(e) => (
                StatusCode::CONFLICT,
                ErrorResponse {
                    message: e,
                    ..Default::default()
                },
            ),
            Error::EpochStale {
                message,
                current_epoch,
                current_through_seq,
                rotation_generation,
            } => (
                StatusCode::CONFLICT,
                ErrorResponse {
                    message,
                    code: Some("EPOCH_STALE".to_string()),
                    current_epoch: Some(current_epoch),
                    current_through_seq: Some(current_through_seq),
                    rotation_generation: Some(rotation_generation),
                },
            ),
            Error::CasConflict {
                message,
                current_epoch,
                current_through_seq,
                rotation_generation,
            } => (
                StatusCode::CONFLICT,
                ErrorResponse {
                    message,
                    code: Some("CAS_CONFLICT".to_string()),
                    current_epoch: Some(current_epoch),
                    current_through_seq: Some(current_through_seq),
                    rotation_generation: Some(rotation_generation),
                },
            ),
            Error::RevocationEpochStale {
                message,
                current_epoch,
            } => (
                StatusCode::CONFLICT,
                ErrorResponse {
                    message,
                    code: Some("REVOCATION_EPOCH_STALE".to_string()),
                    current_epoch: Some(current_epoch),
                    ..Default::default()
                },
            ),
            Error::TooManyRequests(e) => (
                StatusCode::TOO_MANY_REQUESTS,
                ErrorResponse {
                    message: e,
                    ..Default::default()
                },
            ),
            Error::Internal(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                ErrorResponse {
                    message: e,
                    ..Default::default()
                },
            ),
            Error::NotFound => (
                StatusCode::NOT_FOUND,
                ErrorResponse {
                    message: "Not found".to_string(),
                    ..Default::default()
                },
            ),
            Error::BadRequest(e) => (
                StatusCode::BAD_REQUEST,
                ErrorResponse {
                    message: e,
                    ..Default::default()
                },
            ),
        };

        (status, Protobuf(body)).into_response()
    }
}
