//! The server's error type. Every handler returns `Result<_, AppError>`;
//! [`IntoResponse`] turns it into an HTTP status and `{"error": "..."}`.

use std::fmt;

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use common::ErrorResponse;

use crate::database::DbError;

#[derive(Debug)]
pub enum AppError {
    Db(DbError),
    Semaphore(String),
    InvalidCommitment(String),
    NotFound(i32),
    NotOwner,
    AlreadyMember,
    NotMember,
    /// The group changed (another member was added or removed) while this
    /// request was being processed. The client should fetch it and retry.
    Conflict,
    /// The upload isn't the next version of the file: someone replaced it
    /// meanwhile. The client should list the files again.
    StaleVersion,
    /// Replacing or deleting a file without its write token
    /// (only its uploader, or the group owner for deleting, can).
    NotYourFile,
    /// The Semaphore proof is malformed, doesn't match the request or doesn't verify.
    InvalidProof(String),
    /// The proof's nullifier was already used (replayed proof).
    ProofReused,
    /// A malformed request (bad name, bad key...).
    BadRequest(String),
    /// No identity registered with this commitment.
    UnknownIdentity(String),
    InvalidFileName(String),
    FileNotFound(String),
    /// A file over the size limit, or a group over its quota.
    TooLarge(String),
    Io(std::io::Error),
}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        AppError::Io(e)
    }
}

impl From<DbError> for AppError {
    fn from(e: DbError) -> Self {
        match e {
            DbError::Conflict => AppError::Conflict,
            DbError::StaleVersion => AppError::StaleVersion,
            DbError::WrongWriteToken => AppError::NotYourFile,
            DbError::QuotaExceeded => {
                AppError::TooLarge("the group is over its storage quota".into())
            }
            DbError::Io(e) => AppError::Io(e),
            e => AppError::Db(e),
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::InvalidProof(e) => write!(f, "invalid proof: {e}"),
            AppError::ProofReused => write!(f, "this proof was already used"),
            AppError::BadRequest(m) => write!(f, "bad request: {m}"),
            AppError::UnknownIdentity(c) => write!(f, "unknown identity: {c}"),
            AppError::InvalidFileName(n) => write!(f, "invalid file name: {n}"),
            AppError::FileNotFound(n) => write!(f, "file not found: {n}"),
            AppError::TooLarge(m) => write!(f, "too large: {m}"),
            AppError::Io(e) => write!(f, "io error: {e}"),
            AppError::Db(e) => write!(f, "database error: {e}"),
            AppError::Semaphore(e) => write!(f, "semaphore error: {e}"),
            AppError::InvalidCommitment(c) => write!(f, "invalid commitment: {c}"),
            AppError::NotFound(id) => write!(f, "group {id} not found"),
            AppError::NotOwner => write!(f, "only the group owner can do this"),
            AppError::AlreadyMember => write!(f, "identity is already a member"),
            AppError::NotMember => write!(f, "identity is not a member of this group"),
            // Same wording as a stale proof, so clients refetch and retry.
            AppError::StaleVersion => write!(
                f,
                "the file changed meanwhile: refresh the file list and try again"
            ),
            AppError::NotYourFile => write!(
                f,
                "only whoever uploaded this file can replace it (or the group owner delete it)"
            ),
            AppError::Conflict => write!(
                f,
                "the group changed meanwhile (another Merkle root), try again"
            ),
        }
    }
}

impl std::error::Error for AppError {}

impl From<tokio_postgres::Error> for AppError {
    fn from(e: tokio_postgres::Error) -> Self {
        AppError::Db(DbError::Pg(e))
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = match &self {
            AppError::InvalidCommitment(_) | AppError::BadRequest(_) => StatusCode::BAD_REQUEST,
            AppError::NotFound(_) | AppError::UnknownIdentity(_) => StatusCode::NOT_FOUND,
            AppError::NotOwner => StatusCode::FORBIDDEN,
            AppError::AlreadyMember | AppError::Conflict | AppError::StaleVersion => {
                StatusCode::CONFLICT
            }
            AppError::NotYourFile => StatusCode::FORBIDDEN,
            AppError::NotMember => StatusCode::NOT_FOUND,
            AppError::InvalidProof(_) => StatusCode::UNAUTHORIZED,
            AppError::ProofReused => StatusCode::CONFLICT,
            AppError::InvalidFileName(_) => StatusCode::BAD_REQUEST,
            AppError::FileNotFound(_) => StatusCode::NOT_FOUND,
            AppError::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            AppError::Db(_) | AppError::Semaphore(_) | AppError::Io(_) => {
                // Don't leak internals to clients; log them instead.
                eprintln!("internal error: {}", self);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "internal server error".into(),
                    }),
                )
                    .into_response();
            }
        };
        (
            status,
            Json(ErrorResponse {
                error: self.to_string(),
            }),
        )
            .into_response()
    }
}
