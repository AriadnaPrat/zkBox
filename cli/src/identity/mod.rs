use rand::RngCore;
use semaphore::group::{Element, Group};
use semaphore::identity::Identity;
use crate::env::Config;
use keyring::Entry;
use common::Commitment;
use semaphore::utils::to_element;

#[derive(Debug)]
pub struct IdentityUser {
    identity_item: Identity,
    commitment: Commitment,
}

impl IdentityUser {

    // Creates a new IdentityUser with a generated identity and commitment
    pub fn new() -> Self {

        // Verify that a secret is stored in our system KeyChain
        let conf = Config::from_env().expect("Failed to load environment variables");
        let service = conf.service.as_str();
        let user = conf.user.as_str();
        let entry = Entry::new(service, user).unwrap();
        let mut secret = String::new();

        if let Ok(stored) = entry.get_password() {
            // Reuse the secret already stored for this user
            secret = stored;
        } else {

            // Otherwise, generate a random secret key with a high entropy (256 bits) using the OsRng
            let mut bytes = [0u8; 32];
            rand::thread_rng().try_fill_bytes(&mut bytes);

            secret = hex::encode(bytes);

            // Store the secret
            entry.set_password(&secret);
        }

        // Create a new Identity using the secret key
        let identity_item = Identity::new(secret.as_bytes());
        let commitment = to_element(*identity_item.clone().commitment());

        IdentityUser {
            identity_item,
            commitment: commitment,
        }
    }

    pub fn get_commitment(&self) -> &Commitment {
        &self.commitment
    }

}