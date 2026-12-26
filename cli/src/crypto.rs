//! End-to-end encryption of the files in a group.
//!
//! Each group has a random 256-bit **group key**, created by the owner. Files
//! are encrypted with it (XChaCha20-Poly1305) before they leave the CLI, so the
//! server only ever stores ciphertext.
//!
//! The group key reaches each member **wrapped** (encrypted) under a key
//! shared between the owner and that member, obtained with Diffie-Hellman on
//! Baby Jubjub, the curve of Semaphore identities:
//!
//! ```text
//! shared point = owner_secret · member_public_key = member_secret · owner_public_key
//! wrapping key = SHA-256("zkbox-kek-v1" ‖ point ‖ owner ‖ member)
//! ```
//!
//! Public keys come from the server, so before using one the CLI checks that
//! its Poseidon hash is the expected identity commitment: a server that swaps
//! keys can't read anything, it can only make the decryption fail.

use std::str::FromStr;

use anyhow::{Result, anyhow, bail};
use ark_ec::CurveGroup;
use ark_ed_on_bn254::Fq;
use ark_ff::{BigInteger, PrimeField};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use semaphore::baby_jubjub::EdwardsAffine;
use semaphore::identity::PublicKey as SemaphorePublicKey;
use sha2::{Digest, Sha256};

use crate::identity::IdentityUser;

pub type GroupKey = [u8; 32];

pub const NONCE_LEN: usize = 24;

/// The user's public key, in the form the server stores.
pub fn public_key(user: &IdentityUser) -> common::PublicKey {
    let pk = user.identity().public_key();
    common::PublicKey {
        x: pk.x().to_string(),
        y: pk.y().to_string(),
    }
}

/// Parses a public key and checks it belongs to `commitment`.
pub fn verified_point(pk: &common::PublicKey, commitment: &str) -> Result<EdwardsAffine> {
    let x = Fq::from_str(&pk.x).map_err(|_| anyhow!("bad public key"))?;
    let y = Fq::from_str(&pk.y).map_err(|_| anyhow!("bad public key"))?;
    let point = EdwardsAffine::new_unchecked(x, y);
    if !point.is_on_curve() || !point.is_in_correct_subgroup_assuming_on_curve() {
        bail!("public key is not a valid curve point");
    }
    if SemaphorePublicKey::from_point(point)
        .commitment()
        .to_string()
        != commitment
    {
        bail!("the server returned a public key that doesn't match the commitment");
    }
    Ok(point)
}

/// Key that wraps the group key between `owner` and `member`.
/// `other` is the other party's public key point.
fn wrapping_key(user: &IdentityUser, other: EdwardsAffine, owner: &str, member: &str) -> GroupKey {
    let shared = (other * *user.identity().secret_scalar()).into_affine();
    let mut h = Sha256::new();
    h.update(b"zkbox-kek-v1");
    h.update(shared.x.into_bigint().to_bytes_le());
    h.update(shared.y.into_bigint().to_bytes_le());
    h.update(owner.as_bytes());
    h.update(b":");
    h.update(member.as_bytes());
    h.finalize().into()
}

/// A fresh random group key.
pub fn new_group_key() -> GroupKey {
    rand::random()
}

/// Authenticated data of a wrapped key: who it goes from and to, and its
/// epoch, so the server can't hand a member another epoch's key in its place.
/// (Epoch 0 keeps the format of the first version, so existing keys still open.)
fn key_aad(owner: &str, member: &str, epoch: i32) -> String {
    if epoch == 0 {
        format!("zkbox-group-key:{owner}:{member}")
    } else {
        format!("zkbox-group-key:{owner}:{member}:{epoch}")
    }
}

/// Owner side: wraps the group key of `epoch` for `member` (whose public key
/// is `member_point`). The owner can wrap it for themselves by passing their
/// own point.
pub fn wrap_group_key(
    owner: &IdentityUser,
    member: &str,
    member_point: EdwardsAffine,
    epoch: i32,
    group_key: &GroupKey,
) -> Result<String> {
    let kek = wrapping_key(owner, member_point, owner.get_commitment(), member);
    let aad = key_aad(owner.get_commitment(), member, epoch);
    Ok(hex::encode(seal(&kek, group_key, aad.as_bytes())?))
}

/// Member side: recovers the group key of `epoch` from what the owner wrapped
/// for them.
pub fn unwrap_group_key(
    member: &IdentityUser,
    owner: &str,
    owner_point: EdwardsAffine,
    epoch: i32,
    wrapped: &str,
) -> Result<GroupKey> {
    let kek = wrapping_key(member, owner_point, owner, member.get_commitment());
    let aad = key_aad(owner, member.get_commitment(), epoch);
    let blob = hex::decode(wrapped).map_err(|_| anyhow!("bad wrapped key"))?;
    open(&kek, &blob, aad.as_bytes())?
        .try_into()
        .map_err(|_| anyhow!("bad wrapped key"))
}

/// Authenticated data of a file: its group, name and version, so the server
/// can't swap one file for another, nor pass an old version off as a new one.
/// (Version 0, from before versions existed, keeps the old format.)
fn file_aad(group_id: i32, name: &str, version: i32) -> String {
    if version == 0 {
        format!("zkbox-file:{group_id}:{name}")
    } else {
        format!("zkbox-file:{group_id}:{name}:v{version}")
    }
}

/// Encrypts `version` of a file for a group.
pub fn encrypt_file(
    key: &GroupKey,
    group_id: i32,
    name: &str,
    version: i32,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    seal(key, plaintext, file_aad(group_id, name, version).as_bytes())
}

pub fn decrypt_file(
    key: &GroupKey,
    group_id: i32,
    name: &str,
    version: i32,
    blob: &[u8],
) -> Result<Vec<u8>> {
    open(key, blob, file_aad(group_id, name, version).as_bytes())
        .map_err(|_| anyhow!("cannot decrypt '{name}': wrong key or the file was tampered with"))
}

/// nonce ‖ ciphertext
fn seal(key: &GroupKey, msg: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("bad key"))?;
    let nonce: [u8; NONCE_LEN] = rand::random();
    let ct = cipher
        .encrypt(&XNonce::from(nonce), Payload { msg, aad })
        .map_err(|_| anyhow!("encryption failed"))?;
    Ok([nonce.as_slice(), &ct].concat())
}

fn open(key: &GroupKey, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if blob.len() < NONCE_LEN {
        bail!("ciphertext too short");
    }
    let (nonce, ct) = blob.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");
    let cipher = XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("bad key"))?;
    cipher
        .decrypt(&XNonce::from(nonce), Payload { msg: ct, aad })
        .map_err(|_| anyhow!("decryption failed"))
}
