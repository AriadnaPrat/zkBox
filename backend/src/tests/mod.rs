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
        db.drop_tables().expect("Failed to drop database tables");
        db.create_db().expect("Failed to create database tables");

        assert!(db.create_db().is_ok());

    }

    #[test]
    fn insert_group() -> Result<(), Box<dyn std::error::Error>> {

        let mut db = Database::new();
        db.drop_tables().expect("Failed to drop database tables");
        db.create_db().expect("Failed to create database tables");

        let group_name = "Test Group";
        let merkle_root = "Test Merkle Root";
        let owner_pk = "Test Owner Public Key";
        let public_key = "Test Owner Public Key";

        // Insert an identity and group into the database
        db.insert_identity(public_key);
        db.insert_group(group_name, merkle_root, owner_pk)?;

        let groups = db.get_my_groups(owner_pk).expect("Failed to retrieve groups");

        assert!(group_name == groups[0].0);
        Ok(())
    }

}