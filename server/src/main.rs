use server::{api, database::Database};

#[tokio::main]
async fn main() {
    let addr = std::env::var("API_ADDR").unwrap_or_else(|_| "127.0.0.1:3000".to_string());

    let mut db = Database::new().await.expect("Unable to connect to the database");
    db.create_db().await.expect("Failed to create database tables");

    println!("zkBox server listening on http://{addr}");
    api::run(&addr, db).await.expect("Server error");
}
