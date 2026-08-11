use rand::RngCore;
use semaphore::identity::Identity;
use crate::env::Config;
use keyring::Entry;

#[derive(Debug)]
pub struct IdentityUser {
    identity_item: Identity,
    commitment: String,
}

impl IdentityUser {

    // Creates a new IdentityUser with a generated identity and commitment
    pub fn new() -> Self {

        // Verify that a secret is stored in our system KeyChain
        let conf = Config::from_env().expect("Failed to load environment variables");
        let service = conf.service.as_str();
        let user = conf.user.as_str();
        let entry = Entry::new(service, user).unwrap();
        let mut secret_temp = String::new();

        if let Ok(secret) = entry.get_password() {
            
        } else {

            // Otherwise, generate a random secret key with a high entropy (256 bits) using the OsRng
            let mut bytes = [0u8; 32];
            rand::thread_rng().try_fill_bytes(&mut bytes);

            let secret = hex::encode(bytes);

            // Store the secret
            entry.set_password(&secret);
        }

        secret_temp = secret;

        // Create a new Identity using the secret key
        let identity_item = Identity::new(secret_temp.to_bytes);
        let commitment = identity_item.commitment();

        IdentityUser {
            identity_item,
            commitment,
        }
    }

    pub fn get_commitment(&self) -> &str {
        &self.commitment
    }

}