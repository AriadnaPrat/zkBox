//! Limits that keep one client from filling the disk or flooding the server.
//!
//! | Variable               | Default  | What it limits                          |
//! |------------------------|----------|-----------------------------------------|
//! | `MAX_FILE_BYTES`       | 20 MiB   | Size of one (encrypted) file            |
//! | `MAX_GROUP_BYTES`      | 500 MiB  | Total size of a group's files           |
//! | `RATE_LIMIT_PER_MINUTE`| 120      | Requests per minute from one IP (0: off)|
//!
//! The rate limit is per IP address of the TCP connection. Behind a reverse
//! proxy every request comes from the proxy, so limit there instead (and set
//! `RATE_LIMIT_PER_MINUTE=0`).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::{
    Json,
    extract::{ConnectInfo, Request, State},
    http::StatusCode,
    middleware::Next,
    response::{IntoResponse, Response},
};
use common::ErrorResponse;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_file_bytes: usize,
    pub max_group_bytes: i64,
    pub requests_per_minute: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_file_bytes: 20 * 1024 * 1024,
            max_group_bytes: 500 * 1024 * 1024,
            requests_per_minute: 120,
        }
    }
}

fn var<T: std::str::FromStr>(name: &str) -> Option<T> {
    std::env::var(name).ok().and_then(|v| v.trim().parse().ok())
}

impl Limits {
    pub fn from_env() -> Self {
        let d = Limits::default();
        Limits {
            max_file_bytes: var("MAX_FILE_BYTES").unwrap_or(d.max_file_bytes),
            max_group_bytes: var("MAX_GROUP_BYTES").unwrap_or(d.max_group_bytes),
            requests_per_minute: var("RATE_LIMIT_PER_MINUTE").unwrap_or(d.requests_per_minute),
        }
    }

    /// Biggest request body: a file travels base64-encoded (4/3 of its
    /// size), plus room for the proof and the JSON around it.
    pub fn max_body_bytes(&self) -> usize {
        self.max_file_bytes / 3 * 4 + 64 * 1024
    }
}

/// Fixed-window counter of requests per IP.
pub struct RateLimiter {
    per_minute: u32,
    windows: Mutex<HashMap<IpAddr, (Instant, u32)>>,
}

const WINDOW: Duration = Duration::from_secs(60);

impl RateLimiter {
    pub fn new(per_minute: u32) -> Self {
        RateLimiter {
            per_minute,
            windows: Mutex::new(HashMap::new()),
        }
    }

    /// Counts one request from `ip`. `false` if it is over the limit.
    pub fn allow(&self, ip: IpAddr) -> bool {
        if self.per_minute == 0 {
            return true;
        }
        let now = Instant::now();
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        if windows.len() > 10_000 {
            // Forget clients whose window is over, so the map can't grow forever.
            windows.retain(|_, (start, _)| now.duration_since(*start) < WINDOW);
        }
        let (start, count) = windows.entry(ip).or_insert((now, 0));
        if now.duration_since(*start) >= WINDOW {
            *start = now;
            *count = 0;
        }
        *count += 1;
        *count <= self.per_minute
    }
}

/// Middleware: answers `429 Too Many Requests` once an IP goes over the limit.
pub async fn rate_limit(
    State(limiter): State<Arc<RateLimiter>>,
    req: Request,
    next: Next,
) -> Response {
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());
    if let Some(ip) = ip
        && !limiter.allow(ip)
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(ErrorResponse {
                error: "too many requests, wait a minute".into(),
            }),
        )
            .into_response();
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_counts_per_ip() {
        let limiter = RateLimiter::new(2);
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        assert!(limiter.allow(a));
        assert!(limiter.allow(a));
        assert!(!limiter.allow(a));
        assert!(limiter.allow(b));
    }

    #[test]
    fn zero_disables_the_rate_limit() {
        let limiter = RateLimiter::new(0);
        let a: IpAddr = "10.0.0.1".parse().unwrap();
        assert!((0..1000).all(|_| limiter.allow(a)));
    }

    #[test]
    fn body_limit_fits_a_full_size_file() {
        let limits = Limits::default();
        assert!(limits.max_body_bytes() > limits.max_file_bytes / 3 * 4);
    }
}
