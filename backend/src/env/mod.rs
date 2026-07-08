use std::env;
use dotenv::dotenv;

pub struct Config {
    pub host: String,
    pub user: String,
    pub password: String,
    pub name: String,
    pub port: u16,
}

impl Config {
    pub fn from_env() -> Result<Self, std::env::VarError> {
        dotenv().ok(); // Load .env file if it exists
        Ok(Self {
            host: env::var("DB_HOST")?,
            user: env::var("DB_USER")?,
            password: env::var("DB_PASSWORD")?,
            name: env::var("DB_NAME")?,
            port: env::var("DB_PORT")?.parse().unwrap_or(5432), // Default to 5432 if not set
        })
    }
}