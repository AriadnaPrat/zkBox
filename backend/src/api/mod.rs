use axum::{Router, routing::get};
use tokio::net::TcpListener;

/// Builds the HTTP router. Identity/group/file routes will be added here.
pub fn router() -> Router {
    Router::new().route("/health", get(|| async { "ok" }))
}

/// Serves the API on `addr` (e.g. "127.0.0.1:3000").
pub async fn run(addr: &str) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, router()).await
}
