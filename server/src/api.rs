use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    Router,
    extract::DefaultBodyLimit,
    middleware,
    routing::{get, post},
};
use tokio::net::TcpListener;

use crate::config::Config;
use crate::database::Database;
use crate::files::FileStore;
use crate::limits::{self, Limits, RateLimiter};
use crate::routes;

/// Shared state for every handler. `Database` is a connection pool, so
/// requests run in parallel.
#[derive(Clone)]
pub struct AppState {
    pub db: Database,
    pub files: FileStore,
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

/// Serves the API on `config.api_addr`, over HTTPS when a TLS certificate
/// is configured, plain HTTP otherwise.
pub async fn run(config: Config, db: Database) -> std::io::Result<()> {
    let addr = config.api_addr.as_str();
    let state = AppState {
        db,
        files: FileStore::new(&config.files_dir),
        limits: config.limits,
    };
    // The client address is needed for the rate limit.
    let app = router(state).into_make_service_with_connect_info::<SocketAddr>();

    match &config.tls {
        Some(tls) => {
            let _ = rustls::crypto::ring::default_provider().install_default();
            let rustls =
                axum_server::tls_rustls::RustlsConfig::from_pem_file(&tls.cert, &tls.key).await?;
            let addr: SocketAddr = addr
                .parse()
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            println!("zkBox server listening on https://{addr}");
            axum_server::bind_rustls(addr, rustls).serve(app).await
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
