use std::env;
use dotenv::dotenv;

pub struct Config {
    pub host: String,
    pub user: String,
}

impl Config {
    pub fn from_env() -> Result<Self, std::env::VarError> {
        dotenv().ok(); // Load .env file if it exists
        Ok(Self {
            host: env::var("DB_HOST")?,
            user: env::var("DB_USER")?,
        })
    }
}