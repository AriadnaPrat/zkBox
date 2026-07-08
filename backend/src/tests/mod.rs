use crate::env::Config;
use crate::database::Database;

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

    // Testing database connection and table creation
    #[test]
    fn create_database() {

        let mut db = Database::new();
        db.create_db().expect("Failed to create database tables");
        assert!(db.create_db().is_ok());

    }

    // Insert an identity and recover it from the database
    #[test]
    fn insert_identity_test() {
        let mut db = Database::new();
        db.create_db().expect("Failed to create database tables");
        let pk = "test_public";
        let _ = db.insert_identity(pk);
        assert_eq!(&db.get_identity(pk).unwrap().expect("REASON"),pk);
    
    }
}