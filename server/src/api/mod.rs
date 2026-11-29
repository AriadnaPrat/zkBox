use std::sync::Arc;

use axum::{
    Json, Router,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use common::ErrorResponse;
use tokio::{net::TcpListener, sync::Mutex};

use crate::database::Database;
use crate::group::GroupError;
use crate::routes;

/// Shared state for every handler.
///
/// A single connection behind a mutex is enough for now; switch to a pool
/// (e.g. deadpool-postgres) when concurrent requests start to matter.
#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Mutex<Database>>,
}

/// Builds the HTTP router.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/identity", post(routes::identity::register_identity))
        .with_state(state)
}

/// Serves the API on `addr` (e.g. "127.0.0.1:3000").
pub async fn run(addr: &str, db: Database) -> std::io::Result<()> {
    let state = AppState { db: Arc::new(Mutex::new(db)) };
    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, router(state)).await
}

/// Error returned by handlers, converted into a JSON response.
pub struct ApiError(GroupError);

impl<E: Into<GroupError>> From<E> for ApiError {
    fn from(e: E) -> Self {
        ApiError(e.into())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match &self.0 {
            GroupError::InvalidCommitment(_) => StatusCode::BAD_REQUEST,
            GroupError::NotFound(_) => StatusCode::NOT_FOUND,
            GroupError::NotOwner => StatusCode::FORBIDDEN,
            GroupError::AlreadyMember => StatusCode::CONFLICT,
            GroupError::Db(_) | GroupError::Semaphore(_) => {
                // Don't leak internals to clients; log them instead.
                eprintln!("internal error: {}", self.0);
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse { error: "internal server error".into() }),
                )
                    .into_response();
            }
        };
        (status, Json(ErrorResponse { error: self.0.to_string() })).into_response()
    }
}
