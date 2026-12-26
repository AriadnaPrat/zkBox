//! Verification of the Semaphore proofs that authorize every write/read.
//!
//! A proof shows "I know the secret of one of the leaves of the tree with root
//! R" without revealing which leaf. The server checks that:
//!
//! 1. R is the root it expects (the group's current root, or the owner's
//!    commitment for owner-only actions: a one-leaf tree's root is the leaf),
//!    and the proof is for a tree of that group's depth. Otherwise anyone
//!    could make the server fetch the (large) zkeys of every depth.
//! 2. The proof's `message` is the digest of exactly this action
//!    (see `common::*_message`), so it can't be reused for another one.
//! 3. The Groth16 proof verifies.
//! 4. Its nullifier hasn't been used before (no replays).

use semaphore::proof::{Proof, SemaphoreProof};
use semaphore::utils::to_big_uint;
use semaphore::{MAX_TREE_DEPTH, MIN_TREE_DEPTH};

use crate::database::Database;
use crate::error::AppError;

/// Checks a proof for this action and burns its nullifier, so it can never be
/// accepted again. The only way handlers check proofs: verifying without
/// burning would let a captured proof be replayed.
///
/// `expected_depth` is [`common::tree_depth`] of the group's member count,
/// or 1 for identity proofs (one-leaf trees).
pub async fn verify_and_burn(
    db: &Database,
    proof_json: &str,
    expected_root: &str,
    expected_depth: u16,
    expected_message: &str,
) -> Result<(), AppError> {
    let nullifier = verify(proof_json, expected_root, expected_depth, expected_message).await?;
    if db.use_nullifier(&nullifier).await? {
        Ok(())
    } else {
        Err(AppError::ProofReused)
    }
}

/// Verifies `proof_json` against `expected_root` and `expected_message` and
/// returns its nullifier. Runs on a blocking thread: verification is
/// CPU-heavy and the first call downloads the circuit's zkey (blocking HTTP).
/// Any panic inside the library (it `unwrap`s on malformed input) becomes an
/// `InvalidProof` error.
async fn verify(
    proof_json: &str,
    expected_root: &str,
    expected_depth: u16,
    expected_message: &str,
) -> Result<String, AppError> {
    if proof_json.len() > 16 * 1024 {
        return Err(AppError::InvalidProof("proof too large".into()));
    }
    let json = proof_json.to_owned();
    let root = expected_root.to_owned();
    let message = expected_message.to_owned();

    tokio::task::spawn_blocking(move || check(&json, &root, expected_depth, &message))
        .await
        .map_err(|_| AppError::InvalidProof("malformed proof".into()))?
}

fn check(
    json: &str,
    expected_root: &str,
    expected_depth: u16,
    expected_message: &str,
) -> Result<String, AppError> {
    let proof = SemaphoreProof::import(json).map_err(|e| AppError::InvalidProof(e.to_string()))?;

    if !(MIN_TREE_DEPTH..=MAX_TREE_DEPTH).contains(&proof.merkle_tree_depth) {
        return Err(AppError::InvalidProof("bad tree depth".into()));
    }
    if proof.merkle_tree_root.to_string() != expected_root {
        return Err(AppError::InvalidProof(
            "proof is for another Merkle root".into(),
        ));
    }
    // Before anything that may download a zkey.
    if proof.merkle_tree_depth != expected_depth {
        return Err(AppError::InvalidProof(
            "proof is for a tree of another depth".into(),
        ));
    }
    if expected_message.len() > 32
        || proof.message.to_string() != to_big_uint(&expected_message.to_string()).to_string()
    {
        return Err(AppError::InvalidProof("proof is for another action".into()));
    }

    // Never verify against a zkey that doesn't match its pinned hash:
    // a forged key would make forged proofs pass.
    common::zkey::ensure(proof.merkle_tree_depth, semaphore::utils::download_zkey)
        .map_err(AppError::Semaphore)?;

    let nullifier = proof.nullifier.to_string();
    if !Proof::verify_proof(proof) {
        return Err(AppError::InvalidProof("verification failed".into()));
    }
    Ok(nullifier)
}
