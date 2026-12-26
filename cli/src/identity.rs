use std::path::PathBuf;

use anyhow::{Result, bail};
use keyring::Entry;
use semaphore::identity::Identity;

/// The user's Semaphore identity.
///
/// The secret is generated once and kept in the system keychain
/// (Credential Manager / Keychain / Secret Service). If there's no keychain
/// available (e.g. WSL without a Secret Service), it falls back to a file in
/// the user's config directory so the identity survives restarts.
///
/// To use the same identity on another machine, export the secret there
/// with `zkbox identity export` and import it with `zkbox identity import`.
#[derive(Clone)]
pub struct IdentityUser {
    identity_item: Identity,
    secret: String,
    /// Public identity commitment, in decimal (what the server stores).
    commitment: String,
}

// Never print the secret by accident.
impl std::fmt::Debug for IdentityUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityUser")
            .field("commitment", &self.commitment)
            .finish_non_exhaustive()
    }
}

impl Default for IdentityUser {
    fn default() -> Self {
        Self::new()
    }
}

/// Where the secret of this OS user is stored.
struct Store {
    entry: Option<Entry>,
    fallback: Option<PathBuf>,
}

impl Store {
    fn open() -> Self {
        // Keychain entry name. `user` defaults to the OS user, so each account
        // gets its own identity; override it (e.g. `user=alice`) to simulate
        // several people on one machine.
        let service = std::env::var("service").unwrap_or_else(|_| "zkbox".to_string());
        let user = std::env::var("user")
            .or_else(|_| std::env::var("USERNAME"))
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "default".to_string());
        Store {
            entry: Entry::new(&service, &user).ok(),
            fallback: dirs::config_dir().map(|d| d.join("zkbox").join(format!("{user}.secret"))),
        }
    }

    fn load(&self) -> Option<String> {
        self.entry
            .as_ref()
            .and_then(|e| e.get_password().ok())
            .or_else(|| {
                self.fallback
                    .as_ref()
                    .and_then(|p| std::fs::read_to_string(p).ok())
            })
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    fn save(&self, secret: &str) -> Result<()> {
        if self
            .entry
            .as_ref()
            .is_some_and(|e| e.set_password(secret).is_ok())
        {
            // Don't leave an older secret behind in the fallback file.
            if let Some(path) = &self.fallback {
                let _ = std::fs::remove_file(path);
            }
            return Ok(());
        }
        let Some(path) = &self.fallback else {
            bail!("no keychain and no config directory to store the identity in");
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        std::fs::write(path, secret)?;
        restrict_permissions(path);
        Ok(())
    }
}

/// Makes a file readable only by its owner (on Unix; on Windows the files
/// live in the user profile, which only the user can read by default).
#[cfg(unix)]
pub(crate) fn restrict_permissions(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub(crate) fn restrict_permissions(_: &std::path::Path) {}

impl IdentityUser {
    /// Loads the stored identity, or creates and stores a new one.
    pub fn new() -> Self {
        let store = Store::open();
        let secret = store.load().unwrap_or_else(|| {
            // Random 256-bit secret from the OS RNG.
            let secret = hex::encode(rand::random::<[u8; 32]>());
            let _ = store.save(&secret);
            secret
        });
        Self::from_secret(&secret)
    }

    /// Builds an identity from a known secret (used by tests and imports).
    pub fn from_secret(secret: &str) -> Self {
        let identity_item = Identity::new(secret.as_bytes());
        let commitment = identity_item.commitment().to_string();
        IdentityUser {
            identity_item,
            secret: secret.to_string(),
            commitment,
        }
    }

    /// The stored identity, if there is one (doesn't create it).
    pub fn stored() -> Option<Self> {
        Store::open().load().map(|s| Self::from_secret(&s))
    }

    /// Stores `secret` as this user's identity. Refuses to replace a
    /// different identity unless `force` is set, since the old one would be
    /// lost (together with access to its groups).
    pub fn import(secret: &str, force: bool) -> Result<Self> {
        let secret = secret.trim();
        if secret.len() < 16 || secret.len() > 1024 || secret.chars().any(char::is_whitespace) {
            bail!("that doesn't look like a zkBox identity secret");
        }
        let store = Store::open();
        if let Some(current) = store.load()
            && current != secret
            && !force
        {
            bail!(
                "this machine already has another identity ({}). \
                 Export it first if you want to keep it, then run the import with --force",
                Self::from_secret(&current).get_commitment()
            );
        }
        store.save(secret)?;
        Ok(Self::from_secret(secret))
    }

    /// The secret, to back it up or move it to another machine.
    /// Whoever has it **is** this identity: keep it private.
    pub fn export_secret(&self) -> &str {
        &self.secret
    }

    pub fn get_commitment(&self) -> &str {
        &self.commitment
    }

    pub fn identity(&self) -> &Identity {
        &self.identity_item
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_secret_same_identity() {
        let a = IdentityUser::from_secret("0123456789abcdef0123");
        let b = IdentityUser::from_secret(a.export_secret());
        assert_eq!(a.get_commitment(), b.get_commitment());
        assert!(!format!("{a:?}").contains("0123456789abcdef"));
    }
}
