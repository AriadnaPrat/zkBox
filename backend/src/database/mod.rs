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
                public_key TEXT NOT NULL UNIQUE
            );
            ",
        )?;

        self.client.batch_execute(
            "
            CREATE TABLE IF NOT EXISTS group_ (
                id SERIAL PRIMARY KEY,
                name TEXT NOT NULL,
                merkle_root TEXT NOT NULL UNIQUE,
                owner_pk TEXT NOT NULL REFERENCES identity(public_key)
            );
            ",
        )?;

        self.client.batch_execute(
            "
            CREATE TABLE IF NOT EXISTS file (
                id SERIAL PRIMARY KEY,
                file_name TEXT NOT NULL,
                group_root TEXT NOT NULL REFERENCES group_(merkle_root)
            );
            ",
        )?;

        Ok(())
    }

    pub fn drop_tables(&mut self) -> Result<(), postgres::Error> {
        self.client.batch_execute(
            "
            DROP TABLE IF EXISTS file;
            DROP TABLE IF EXISTS group_;
            DROP TABLE IF EXISTS identity;
            ",
        )?;
        Ok(())
    }
    
    pub fn insert_identity(&mut self, public_key: &str) -> Result<(), postgres::Error> {

        self.client.execute(
            "INSERT INTO identity (public_key) VALUES ($1) ON CONFLICT (public_key) DO NOTHING",
            &[&public_key],
        )?;
        Ok(())
    }

    pub fn insert_group(&mut self, name: &str, merkle_root: &str, owner_pk: &str) -> Result<(), postgres::Error> {
        self.client.execute(
            "INSERT INTO group_ (name, merkle_root, owner_pk) VALUES ($1, $2, $3) ON CONFLICT (merkle_root) DO NOTHING",
            &[&name, &merkle_root, &owner_pk],
        )?;
        Ok(())
    }

    pub fn insert_file(&mut self, file_name: &str, group_root: &str) -> Result<(), postgres::Error> {
        self.client.execute(
            "INSERT INTO file (file_name, group_root) VALUES ($1, $2) ON CONFLICT (file_name) DO NOTHING",
            &[&file_name, &group_root],
        )?;
        Ok(())
    }

    pub fn get_my_groups(&mut self, owner_pk: &str) -> Result<Vec<(String, String)>, postgres::Error> {
        let mut groups = Vec::new();

        for row in self.client.query(
            "SELECT name, merkle_root FROM \"group_\" WHERE owner_pk = $1",
            &[&owner_pk],
        )? {

            let name: String = row.get(0);
            let merkle_root: String = row.get(1);

            groups.push((name, merkle_root));
        }

        Ok(groups)
    }

    pub fn get_files_per_group(&mut self, group_root: &str) -> Result<Vec<String>, postgres::Error> {
        let mut files = Vec::new();

        for row in self.client.query(
            "SELECT file_name FROM \"file\" WHERE group_root = $1",
            &[&group_root],
        )? {

            let file_name: String = row.get(0);

            files.push(file_name);
        }

        Ok(files)
    }

}
