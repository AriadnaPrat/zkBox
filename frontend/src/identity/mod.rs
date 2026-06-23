use k256::ecdsa::SigningKey;
use keyring::Entry;
use rand::rngs::OsRng;

const SERVICE: &str = "cli-monitor";
const SK_KEY: &str = "secret_key";
const PK_KEY: &str = "public_key";

#[derive(Debug, Default)]
pub struct Identity {
    pub public_key: String,
}

impl Identity {

    // Generate sk and pk
    pub fn generate() -> anyhow::Result<Self> {

        let sk = SigningKey::random(&mut OsRng);
        let pk = sk.verifying_key();

        Entry::new(SERVICE, SK_KEY)?.set_password(&hex::encode(sk.to_bytes()))?;
        Entry::new(SERVICE, PK_KEY)?.set_password(&hex::encode(pk.to_sec1_bytes()))?;

        Self::load()
    }

    // Load pk from disk
    pub fn load() -> anyhow::Result<Self> {
        Ok(Self {
            public_key: Entry::new(SERVICE, PK_KEY)?
                .get_password()
                .map_err(|_| anyhow::anyhow!("No identity in keychain"))?,
        })
    }

    // Init session or create a user
    pub fn init_session() -> anyhow::Result<(Self, bool)> {
        Self::load()
            .map(|i| (i, false))
            .or_else(|_| Self::generate().map(|i| (i, true)))
    }

    // Sign a message
    pub fn signing_key(&self) -> anyhow::Result<SigningKey> {

        let sk_hex = Entry::new(SERVICE, SK_KEY)?
            .get_password()
            .map_err(|_| anyhow::anyhow!("No SK in keychain"))?;

        Ok(SigningKey::from_bytes(hex::decode(sk_hex)?.as_slice().into())?)
    }

    // Return public key
    pub fn public_key(&self) -> &str {
        &self.public_key
    }
}