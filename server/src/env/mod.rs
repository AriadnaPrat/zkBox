use dotenv::dotenv;
use std::env;

pub struct Config {
    pub host: String,
    pub user: String,
    pub password: String,
    pub name: String,
    pub port: u16,
    /// `DB_POOL_SIZE`, default 16.
    pub pool_size: usize,
}

impl Config {
    pub fn from_env() -> Result<Self, std::env::VarError> {
        dotenv().ok(); // Load .env file if it exists
        Ok(Self {
            host: env::var("DB_HOST")?,
            user: env::var("DB_USER")?,
            password: env::var("DB_PASSWORD")?,
            name: env::var("DB_NAME")?,
            port: env::var("DB_PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(5432),
            pool_size: env::var("DB_POOL_SIZE")
                .ok()
                .and_then(|p| p.parse().ok())
                .filter(|&n| n > 0)
                .unwrap_or(16),
        })
    }
}
