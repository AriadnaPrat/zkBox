//! zkBox CLI: terminal app to create groups, add members and share files,
//! authenticating every action with Semaphore zero-knowledge proofs and
//! encrypting every file end to end.

pub mod api;
pub mod crypto;
pub mod file;
pub mod identity;
pub mod session;
pub mod state;
pub mod tui;
pub mod zk;

pub use identity::IdentityUser;
pub use session::Session;
pub use tui::App;
