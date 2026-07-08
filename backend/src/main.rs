
use backend::database::Database;

fn main() {

    // Initialize the database
    let mut db = Database::new();

    // Create the database tables if they don't exist
    db.create_db().expect("Failed to create database tables");



}
