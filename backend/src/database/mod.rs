use postgres::{Client, NoTls};
use crate::env::Config;

pub struct Database {
    client: Client,
}

impl Database {

    pub fn new() -> Self {
        let env_config = Config::from_env().expect("Failed to load environment variables");
        let connection_string = format!(
            "host={} port={} dbname={} user={} password={}",
            env_config.host,
            env_config.port,
            env_config.name,
            env_config.user,
            env_config.password
        );
        let client = Client::connect(&connection_string, NoTls).expect("Unable database connection");
        Database { client }
    }

    pub fn create_db(&mut self) -> Result<(), postgres::Error> {
        self.client.batch_execute(
            "
            CREATE TABLE IF NOT EXISTS identity (
                id SERIAL PRIMARY KEY,
                public_key TEXT NOT NULL
            );
            ",
        )?;

        self.client.batch_execute(
            "
            CREATE TABLE IF NOT EXISTS groups (
                id SERIAL PRIMARY KEY,
                name TEXT NOT NULL,
                merkle_root TEXT NOT NULL
            );
            ",
        )?;

        Ok(())
    }
    
    pub fn insert_identity(&mut self, public_key: &str) -> Result<(), postgres::Error> {
        self.client.execute(
            "INSERT INTO identity (public_key) VALUES ($1)",
            &[&public_key],
        )?;
        Ok(())
    }
    
    pub fn get_identity(&mut self, pk: &str) -> Result<Option<String>, postgres::Error> {
        let row = self.client.query_opt(
            "SELECT public_key FROM identity WHERE public_key = $1",
            &[&pk],
        )?;
        Ok(row.map(|r| r.get(0)))
    }

    pub fn insert_group(&mut self, name: &str, merkle_root: &str) -> Result<(), postgres::Error> {
        self.client.execute(
            "INSERT INTO groups (name, merkle_root) VALUES ($1, $2)",
            &[&name, &merkle_root],
        )?;
        Ok(())
    }
    
    pub fn insert_file(&mut self, file_name: &str, file_hash: &str) -> Result<(), postgres::Error> {
        self.client.execute(
            "INSERT INTO files (file_name, file_hash) VALUES ($1, $2)",
            &[&file_name, &file_hash],
        )?;
        Ok(())
    }

    fn get_groups(&mut self) -> Result<Vec<(i32, String, String)>, postgres::Error> {
        let mut groups = Vec::new();
        for row in self.client.query("SELECT id, name, merkle_root FROM groups", &[])? {
            let id: i32 = row.get(0);
            let name: String = row.get(1);
            let merkle_root: String = row.get(2);
            groups.push((id, name, merkle_root));
        }
        Ok(groups)
    }

}
