//! Types shared between `cli` and `server`.
//!
//! Everything that travels between client and server (groups, commitments,
//! proofs...) should be defined here, exactly once.
//!
//! Commitments, public keys and Merkle roots always travel as decimal
//! numbers, the same way Semaphore represents them.
//!
//! Semaphore proofs travel as the JSON produced by
//! `SemaphoreProof::export()`.
//!
//! - [`messages`]: the message each proof is bound to.
//! - [`types`]: API requests and responses.
//! - [`tree`]: Merkle tree leaves and depths.
//! - [`zkey`]: the pinned circuit keys.
//!
//! Everything is re-exported at the top, so `common::GroupInfo` works.

pub mod messages;
pub mod tree;
pub mod types;
pub mod zkey;

pub use messages::*;
pub use tree::*;
pub use types::*;
