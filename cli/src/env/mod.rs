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
            // Valores por defecto: el .env es opcional y solo sirve para sobrescribirlos
            service: env::var("service").unwrap_or_else(|_| "zkbox".to_string()),
            // Por defecto, el usuario del sistema operativo: cada cuenta tiene su propia identidad
            user: env::var("user")
                .or_else(|_| env::var("USERNAME"))
                .or_else(|_| env::var("USER"))
                .unwrap_or_else(|_| "default".to_string()),
        })
    }
}