//! All the server's settings, read once from the environment (and `.env`)
//! at startup. Nothing else in the server reads environment variables.
//!
//! | Variable                        | Default          |                                          |
//! |---------------------------------|------------------|------------------------------------------|
//! | `DB_HOST`, `DB_USER`, `DB_PASSWORD`, `DB_NAME` | required | PostgreSQL connection          |
//! | `DB_PORT`                       | `5432`           |                                          |
//! | `DB_POOL_SIZE`                  | `16`             | Database connections kept open           |
//! | `API_ADDR`                      | `127.0.0.1:3000` | Address to listen on                     |
//! | `TLS_CERT_FILE`, `TLS_KEY_FILE` | —                | Serve HTTPS with this certificate and key|
//! | `FILES_DIR`                     | `data/files`     | Where the encrypted files are stored     |
//! | `MAX_FILE_BYTES`                | 20 MiB           | See [`Limits`]                           |
//! | `MAX_GROUP_BYTES`               | 500 MiB          |                                          |
//! | `RATE_LIMIT_PER_MINUTE`         | `120`            |                                          |

use std::path::PathBuf;
use std::str::FromStr;

use crate::limits::Limits;

pub struct DbConfig {
    pub host: String,
    pub user: String,
    pub password: String,
    pub name: String,
    pub port: u16,
    pub pool_size: usize,
}

pub struct TlsFiles {
    pub cert: String,
    pub key: String,
}

pub struct Config {
    pub db: DbConfig,
    pub api_addr: String,
    /// `None`: plain HTTP.
    pub tls: Option<TlsFiles>,
    pub files_dir: PathBuf,
    pub limits: Limits,
}

/// A variable that must be set.
fn required(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{name} is not set (see .env.example)"))
}

/// An optional variable; set but malformed is an error, not the default.
fn optional<T: FromStr>(name: &str, default: T) -> Result<T, String> {
    match std::env::var(name).ok().filter(|v| !v.trim().is_empty()) {
        None => Ok(default),
        Some(v) => v
            .trim()
            .parse()
            .map_err(|_| format!("{name} has an invalid value: {v}")),
    }
}

impl Config {
    pub fn from_env() -> Result<Self, String> {
        dotenv::dotenv().ok(); // Load .env if it exists.

        let db = DbConfig {
            host: required("DB_HOST")?,
            user: required("DB_USER")?,
            password: required("DB_PASSWORD")?,
            name: required("DB_NAME")?,
            port: optional("DB_PORT", 5432)?,
            pool_size: optional("DB_POOL_SIZE", 16usize)?.max(1),
        };

        let tls = match (
            optional("TLS_CERT_FILE", String::new())?,
            optional("TLS_KEY_FILE", String::new())?,
        ) {
            (cert, key) if !cert.is_empty() && !key.is_empty() => Some(TlsFiles { cert, key }),
            (cert, key) if cert.is_empty() && key.is_empty() => None,
            _ => return Err("set both TLS_CERT_FILE and TLS_KEY_FILE, or neither".into()),
        };

        let d = Limits::default();
        let limits = Limits {
            max_file_bytes: optional("MAX_FILE_BYTES", d.max_file_bytes)?,
            max_group_bytes: optional("MAX_GROUP_BYTES", d.max_group_bytes)?,
            requests_per_minute: optional("RATE_LIMIT_PER_MINUTE", d.requests_per_minute)?,
        };

        Ok(Config {
            db,
            api_addr: optional("API_ADDR", "127.0.0.1:3000".to_string())?,
            tls,
            files_dir: PathBuf::from(optional("FILES_DIR", "data/files".to_string())?),
            limits,
        })
    }
}
