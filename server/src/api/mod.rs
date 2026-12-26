use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    Json, Router,
    extract::DefaultBodyLimit,
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use common::ErrorResponse;
use tokio::net::TcpListener;

use crate::database::Database;
use crate::group::GroupError;
use crate::limits::{self, Limits, RateLimiter};
use crate::routes;

/// Shared state for every handler. `Database` is a connection pool, so
/// requests run in parallel.
#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub limits: Limits,
}

/// Builds the HTTP router.
///
/// Everything that reveals who is in a group or what it holds needs a proof:
/// a one-leaf proof of your own identity (`/groups/query`), or an anonymous
/// membership proof (`/files/...`). Only public keys are public.
pub fn router(state: AppState) -> Router {
    let limiter = Arc::new(RateLimiter::new(state.limits.requests_per_minute));
    let max_body = state.limits.max_body_bytes();
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/identity", post(routes::identity::register_identity))
        .route(
            "/identity/{commitment}",
            get(routes::identity::get_identity),
        )
        .route("/groups", post(routes::group::create_group))
        .route("/groups/query", post(routes::group::query_groups))
        .route("/groups/{id}/members", post(routes::group::add_member))
        .route(
            "/groups/{id}/members/remove",
            post(routes::group::remove_member),
        )
        .route("/groups/{id}/files", post(routes::file::upload_file))
        .route("/groups/{id}/files/list", post(routes::file::list_files))
        .route(
            "/groups/{id}/files/download",
            post(routes::file::download_file),
        )
        .route("/groups/{id}/files/delete", post(routes::file::delete_file))
        .layer(DefaultBodyLimit::max(max_body))
        .layer(middleware::from_fn_with_state(limiter, limits::rate_limit))
        .with_state(state)
}

/// TLS certificate and key (PEM) from `TLS_CERT_FILE` / `TLS_KEY_FILE`.
fn tls_files() -> Option<(String, String)> {
    let cert = std::env::var("TLS_CERT_FILE")
        .ok()
        .filter(|s| !s.is_empty())?;
    let key = std::env::var("TLS_KEY_FILE")
        .ok()
        .filter(|s| !s.is_empty())?;
    Some((cert, key))
}

/// Serves the API on `addr` (e.g. "127.0.0.1:3000"), over HTTPS when
/// `TLS_CERT_FILE` and `TLS_KEY_FILE` are set, plain HTTP otherwise.
pub async fn run(addr: &str, db: Database) -> std::io::Result<()> {
    let state = AppState {
        db,
        limits: Limits::from_env(),
    };
    // The client address is needed for the rate limit.
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();

    match tls_files() {
        Some((cert, key)) => {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let config = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key).await?;
            let addr: SocketAddr = addr
                .parse()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            println!("zkBox server listening on https://{addr}");
            axum_server::bind_rustls(addr, config).serve(app).await
        }
        None => {
            let listener = TcpListener::bind(addr).await?;
            println!(
                "zkBox server listening on http://{addr} (no TLS: set TLS_CERT_FILE and TLS_KEY_FILE)"
            );
            axum::serve(listener, app).await
        }
    }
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
            GroupError::InvalidCommitment(_) | GroupError::BadRequest(_) => StatusCode::BAD_REQUEST,
            GroupError::NotFound(_) | GroupError::UnknownIdentity(_) => StatusCode::NOT_FOUND,
            GroupError::NotOwner => StatusCode::FORBIDDEN,
            GroupError::AlreadyMember | GroupError::Conflict => StatusCode::CONFLICT,
            GroupError::NotMember => StatusCode::NOT_FOUND,
            GroupError::InvalidProof(_) => StatusCode::UNAUTHORIZED,
            GroupError::ProofReused => StatusCode::CONFLICT,
            GroupError::InvalidFileName(_) => StatusCode::BAD_REQUEST,
            GroupError::FileNotFound(_) => StatusCode::NOT_FOUND,
            GroupError::TooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            GroupError::Db(_) | GroupError::Semaphore(_) | GroupError::Io(_) => {
                // Don't leak internals to clients; log them instead.
                eprintln!("internal error: {}", self.0);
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
                error: self.0.to_string(),
            }),
        )
            .into_response()
    }
}
