//! Generation of the Semaphore proofs the server asks for.
//!
//! - Membership proof: "I am one of the members of this group", over the
//!   group's tree rebuilt from its public member list.
//! - Owner proof: same thing over a one-leaf tree that only contains the
//!   user's own commitment. Its root is the commitment itself, so it proves
//!   the user holds that identity.
//!
//! The first proof for each tree depth downloads the circuit's zkey
//! (a few MB, cached in the temp dir), so it can take a while.

use anyhow::{Context, Result, anyhow, bail};
use num_bigint::BigUint;
use semaphore::group::{ELEMENT_SIZE, Element, Group};
use semaphore::proof::{GroupOrMerkleProof, Proof};

use crate::identity::IdentityUser;

/// Proof that the user is a member of the group with these `members`.
pub fn membership_proof(user: &IdentityUser, members: &[String], message: &str) -> Result<String> {
    if !members.iter().any(|m| m == user.get_commitment()) {
        bail!("you are not a member of this group");
    }
    let leaves = members
        .iter()
        .map(|m| commitment_to_element(m))
        .collect::<Result<Vec<_>>>()?;
    prove(user, &leaves, message)
}

/// Proof that the user owns their identity commitment.
pub fn owner_proof(user: &IdentityUser, message: &str) -> Result<String> {
    let leaf = commitment_to_element(user.get_commitment())?;
    prove(user, &[leaf], message)
}

fn prove(user: &IdentityUser, leaves: &[Element], message: &str) -> Result<String> {
    let group = Group::new(leaves).map_err(|e| anyhow!("{e:?}"))?;
    let depth = group.depth().max(1) as u16;
    // Random scope: each proof gets a fresh nullifier, which the server
    // burns so the same proof can't be replayed.
    let scope = hex::encode(rand::random::<[u8; 16]>());

    // Only prove with a zkey that matches its pinned hash.
    common::zkey::ensure(depth, semaphore::utils::download_zkey).map_err(|e| anyhow!(e))?;

    // The prover prints debug info with `println!`, which would scribble over
    // the TUI. Silence stdout while it runs (nothing else draws meanwhile).
    let _quiet = gag::Gag::stdout().ok();
    let proof = Proof::generate_proof(
        user.identity().clone(),
        GroupOrMerkleProof::Group(group),
        message.to_string(),
        scope,
        depth,
    )
    .context("failed to generate the ZK proof")?;
    proof.export().map_err(|e| anyhow!("{e:?}"))
}

/// Decimal commitment -> Merkle leaf (little-endian bytes).
pub fn commitment_to_element(commitment: &str) -> Result<Element> {
    let value: BigUint = commitment
        .parse()
        .map_err(|_| anyhow!("invalid commitment: {commitment}"))?;
    let bytes = value.to_bytes_le();
    if bytes.len() > ELEMENT_SIZE {
        bail!("invalid commitment: {commitment}");
    }
    let mut element = [0u8; ELEMENT_SIZE];
    element[..bytes.len()].copy_from_slice(&bytes);
    Ok(element)
}
