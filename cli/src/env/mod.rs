use std::env;
use dotenv::dotenv;

pub struct Config {
    pub service: String,
    pub user: String,
}

impl Config {
    pub fn from_env() -> Result<Self, std::env::VarError> {
        dotenv().ok(); // Load .env file if it exists
        Ok(Self {
            // Defaults: the .env file is optional and only overrides them
            service: env::var("service").unwrap_or_else(|_| "zkbox".to_string()),
            // Defaults to the OS user: each account gets its own identity
            user: env::var("user")
                .or_else(|_| env::var("USERNAME"))
                .or_else(|_| env::var("USER"))
                .unwrap_or_else(|_| "default".to_string()),
        })
    }
}