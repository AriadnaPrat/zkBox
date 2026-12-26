use std::path::PathBuf;

use keyring::Entry;
use semaphore::identity::Identity;

/// The user's Semaphore identity.
///
/// The secret is generated once and kept in the system keychain
/// (Credential Manager / Keychain / Secret Service). If there's no keychain
/// available (e.g. WSL without a Secret Service), it falls back to a file in
/// the user's config directory so the identity survives restarts.
#[derive(Debug, Clone)]
pub struct IdentityUser {
    identity_item: Identity,
    /// Public identity commitment, in decimal (what the server stores).
    commitment: String,
}

impl Default for IdentityUser {
    fn default() -> Self {
        Self::new()
    }
}

impl IdentityUser {
    /// Loads the stored identity, or creates and stores a new one.
    pub fn new() -> Self {
        // Keychain entry name. `user` defaults to the OS user, so each account
        // gets its own identity; override it (e.g. `user=alice`) to simulate
        // several people on one machine.
        let service = std::env::var("service").unwrap_or_else(|_| "zkbox".to_string());
        let user = std::env::var("user")
            .or_else(|_| std::env::var("USERNAME"))
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "default".to_string());
        let entry = Entry::new(&service, &user).ok();
        let fallback = fallback_path(&user);

        let stored = entry
            .as_ref()
            .and_then(|e| e.get_password().ok())
            .or_else(|| {
                fallback
                    .as_ref()
                    .and_then(|p| std::fs::read_to_string(p).ok())
            })
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let secret = stored.unwrap_or_else(|| {
            // Random 256-bit secret from the OS RNG.
            let bytes: [u8; 32] = rand::random();
            let secret = hex::encode(bytes);
            let saved = entry
                .as_ref()
                .is_some_and(|e| e.set_password(&secret).is_ok());
            if !saved && let Some(path) = &fallback {
                if let Some(dir) = path.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                let _ = std::fs::write(path, &secret);
            }
            secret
        });

        Self::from_secret(&secret)
    }

    /// Builds an identity from a known secret (used by tests).
    pub fn from_secret(secret: &str) -> Self {
        let identity_item = Identity::new(secret.as_bytes());
        let commitment = identity_item.commitment().to_string();
        IdentityUser {
            identity_item,
            commitment,
        }
    }

    pub fn get_commitment(&self) -> &str {
        &self.commitment
    }

    pub fn identity(&self) -> &Identity {
        &self.identity_item
    }
}

fn fallback_path(user: &str) -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("zkbox").join(format!("{user}.secret")))
}
