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
            service: env::var("service")?, 
            user: env::var("user")?, 
        })
    }
}