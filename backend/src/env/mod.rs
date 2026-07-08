use std::env;

pub struct Config {
    pub host: String,
    pub user: String,
}

impl Config {
    pub fn from_env() -> Result<Self, std::env::VarError> {
        Ok(Self {
            host: env::var("DB_HOST")?,
            user: env::var("DB_USER")?,
        })
    }
}