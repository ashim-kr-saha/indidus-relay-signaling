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

    #[error("Conflict: {0}")]
    Conflict(String),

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
        let (status, error_message) = match self {
            Error::Db(e) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            Error::Auth(e) => (StatusCode::UNAUTHORIZED, e),
            Error::DeviceRevoked(e) => (StatusCode::FORBIDDEN, e),
            Error::Conflict(e) => (StatusCode::CONFLICT, e),
            Error::TooManyRequests(e) => (StatusCode::TOO_MANY_REQUESTS, e),
            Error::Internal(e) => (StatusCode::INTERNAL_SERVER_ERROR, e),
            Error::NotFound => (StatusCode::NOT_FOUND, "Not found".to_string()),
            Error::BadRequest(e) => (StatusCode::BAD_REQUEST, e),
        };

        let body = Protobuf(ErrorResponse {
            message: error_message,
        });

        (status, body).into_response()
    }
}
