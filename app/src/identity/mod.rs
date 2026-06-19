use secp256k1::{Secp256k1, SecretKey, PublicKey};

use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf};

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Identity {
    pub secret_key: String,  
    pub public_key: String,  
}

impl Identity {
    /// Generate a new identity (SK + PK)
    pub fn generate() -> Self {
        let secp = Secp256k1::new();
        let (sk, pk) = secp.generate_keypair(&mut OsRng);

        Identity {
            secret_key: hex::encode(sk.secret_bytes()),
            public_key: hex::encode(pk.serialize()),
        }
    }

    /// Carga desde disco, o genera y guarda si no existe
    pub fn load_or_create() -> anyhow::Result<Self> {
        let path = identity_path();

        if path.exists() {
            let data = fs::read_to_string(&path)?;
            let identity: Identity = serde_json::from_str(&data)?;
            Ok(identity)
        } else {
            let identity = Identity::generate();
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&path, serde_json::to_string_pretty(&identity)?)?;
            Ok(identity)
        }
    }

    pub fn is_new(path: &PathBuf) -> bool {
        !path.exists()
    }
}

pub fn identity_path() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("app")
        .join("identity.json")
}