use server::{api, config::Config, database::Database};

#[tokio::main]
async fn main() {
    let config = Config::from_env().unwrap_or_else(|e| {
        eprintln!("zkBox server: {e}");
        std::process::exit(1);
    });

    let db = Database::new(&config.db)
        .await
        .expect("Unable to connect to the database");
    db.create_db()
        .await
        .expect("Failed to create database tables");

    api::run(config, db).await.expect("Server error");
}
