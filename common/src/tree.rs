//! Semaphore Merkle tree leaves and depths, shared so the server and the
//! CLI compute them the same way.

use num_bigint::BigUint;

/// A Semaphore tree leaf or node: 32 little-endian bytes
/// (the same as `semaphore::group::Element`).
pub type Leaf = [u8; 32];

/// Decimal commitment -> tree leaf. `None` if it isn't a number that fits.
pub fn commitment_to_leaf(commitment: &str) -> Option<Leaf> {
    if commitment.is_empty() || !commitment.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bytes = commitment.parse::<BigUint>().ok()?.to_bytes_le();
    let mut leaf = [0u8; 32];
    leaf.get_mut(..bytes.len())?.copy_from_slice(&bytes);
    Some(leaf)
}

/// Tree leaf or node -> decimal, the representation Semaphore uses for
/// commitments and roots.
pub fn leaf_to_decimal(leaf: &Leaf) -> String {
    BigUint::from_bytes_le(leaf).to_string()
}

/// Depth of the Semaphore tree of a group with `members` leaves, as used in
/// proofs (never below 1).
pub fn tree_depth(members: usize) -> u16 {
    let mut depth = 0u16;
    while (1usize << depth) < members {
        depth += 1;
    }
    depth.max(1)
}
