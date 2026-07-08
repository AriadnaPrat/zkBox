use crate::env::Config;

#[cfg(test)]
mod tests {
    use super::*;

    // Testing upload variables from .env file
    #[test]
    fn env_test() {
        let env_config = Config::from_env().expect("Failed to load environment variables");
        assert!(!env_config.host.is_empty());
        assert!(!env_config.user.is_empty());
        
    }
}