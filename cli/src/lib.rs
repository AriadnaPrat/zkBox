//! zkBox CLI: terminal app to create groups, add members and share files,
//! authenticating every action with Semaphore zero-knowledge proofs.

pub mod api;
pub mod env;
pub mod file;
pub mod identity;
pub mod tui;
pub mod zk;

pub use identity::IdentityUser;
pub use tui::App;
