//! Everything a user does against the server, with the proofs and the
//! encryption it needs. The TUI and the end-to-end test both use this.

use std::collections::HashMap;

use anyhow::{Context, Result, anyhow, bail};
use common::{FileEntry, GroupInfo, MemberKey, WrappedKey};
use semaphore::baby_jubjub::EdwardsAffine;

use crate::api::Api;
use crate::crypto::{self, GroupKey};
use crate::identity::IdentityUser;
use crate::zk;

pub struct Session {
    pub identity: IdentityUser,
    pub api: Api,
    /// Group keys already unwrapped, by (group id, epoch).
    keys: HashMap<(i32, i32), GroupKey>,
}

impl Session {
    pub fn new(identity: IdentityUser, api: Api) -> Self {
        Session {
            identity,
            api,
            keys: HashMap::new(),
        }
    }

    pub fn me(&self) -> &str {
        self.identity.get_commitment()
    }

    /// Publishes our public key if the server doesn't have it yet
    /// (owners need it to share group keys with us).
    pub fn ensure_registered(&self) -> Result<()> {
        let known = self
            .api
            .get_identity(self.me())?
            .and_then(|i| i.public_key)
            .is_some_and(|pk| pk == crypto::public_key(&self.identity));
        if !known {
            let pk = crypto::public_key(&self.identity);
            let proof = zk::owner_proof(
                &self.identity,
                &common::register_identity_message(self.me(), &pk),
            )?;
            self.api.register_identity(self.me(), pk, proof)?;
        }
        Ok(())
    }

    /// Public key of `commitment`, checked against the commitment.
    fn point_of(&self, commitment: &str) -> Result<EdwardsAffine> {
        let pk = self
            .api
            .get_identity(commitment)?
            .and_then(|i| i.public_key)
            .ok_or_else(|| {
                anyhow!("that identity hasn't opened zkBox yet, so it has no public key")
            })?;
        crypto::verified_point(&pk, commitment)
    }

    /// All the groups we're in (owned ones included). Needs a proof.
    pub fn groups(&self) -> Result<Vec<GroupInfo>> {
        let proof = zk::owner_proof(&self.identity, &common::query_groups_message(self.me()))?;
        self.api.query_groups(self.me(), proof)
    }

    /// Latest state of one group.
    pub fn group(&self, id: i32) -> Result<GroupInfo> {
        self.groups()?
            .into_iter()
            .find(|g| g.id == id)
            .ok_or_else(|| anyhow!("group {id} not found (or you're not a member)"))
    }

    pub fn create_group(&mut self, name: &str) -> Result<GroupInfo> {
        let key = crypto::new_group_key();
        let my_point = crypto::verified_point(&crypto::public_key(&self.identity), self.me())?;
        let wrapped = crypto::wrap_group_key(&self.identity, self.me(), my_point, 0, &key)?;
        let proof = zk::owner_proof(
            &self.identity,
            &common::create_group_message(name, &wrapped),
        )?;
        let group = self.api.create_group(name, self.me(), wrapped, proof)?;
        self.keys.insert((group.id, 0), key);
        Ok(group)
    }

    /// The group key of `epoch`, unwrapped with our identity.
    pub fn group_key(&mut self, group: &GroupInfo, epoch: i32) -> Result<GroupKey> {
        if let Some(key) = self.keys.get(&(group.id, epoch)) {
            return Ok(*key);
        }
        let wrapped = group
            .my_wrapped_keys
            .iter()
            .find(|k| k.epoch == epoch)
            .ok_or_else(|| {
                anyhow!("you don't have the group key of epoch {epoch} (refresh the group with r)")
            })?;
        let owner_point = self.point_of(&group.owner_commitment)?;
        let key = crypto::unwrap_group_key(
            &self.identity,
            &group.owner_commitment,
            owner_point,
            epoch,
            &wrapped.key,
        )
        .context("cannot unwrap the group key")?;
        self.keys.insert((group.id, epoch), key);
        Ok(key)
    }

    /// Owner only: adds `member` and shares every group key so far with them.
    pub fn add_member(&mut self, group: &GroupInfo, member: &str) -> Result<GroupInfo> {
        if group.owner_commitment != self.me() {
            bail!("only the owner can add members");
        }
        zk::commitment_to_element(member)?;
        let member_point = self.point_of(member)?;
        let mut wrapped_keys = Vec::new();
        for epoch in 0..=group.key_epoch {
            let key = self.group_key(group, epoch)?;
            wrapped_keys.push(WrappedKey {
                epoch,
                key: crypto::wrap_group_key(&self.identity, member, member_point, epoch, &key)?,
            });
        }
        let proof = zk::owner_proof(
            &self.identity,
            &common::add_member_message(group.id, member, &wrapped_keys),
        )?;
        self.api.add_member(group.id, member, wrapped_keys, proof)
    }

    /// Owner only: removes `member` and rotates the group key. The remaining
    /// members get a new key (next epoch); files uploaded from now on are
    /// encrypted with it, so the removed member can't read them even if they
    /// got hold of the ciphertext.
    pub fn remove_member(&mut self, group: &GroupInfo, member: &str) -> Result<GroupInfo> {
        if group.owner_commitment != self.me() {
            bail!("only the owner can remove members");
        }
        if member == self.me() {
            bail!("the owner can't leave their own group");
        }
        if !group.members.iter().any(|m| m == member) {
            bail!("that identity isn't a member of this group");
        }
        let new_epoch = group.key_epoch + 1;
        let key = crypto::new_group_key();
        let mut wrapped_keys = Vec::new();
        for m in group.members.iter().filter(|m| *m != member) {
            let point = self.point_of(m)?;
            wrapped_keys.push(MemberKey {
                member: m.clone(),
                key: crypto::wrap_group_key(&self.identity, m, point, new_epoch, &key)?,
            });
        }
        let proof = zk::owner_proof(
            &self.identity,
            &common::remove_member_message(group.id, member, new_epoch, &wrapped_keys),
        )?;
        let updated = self
            .api
            .remove_member(group.id, member, new_epoch, wrapped_keys, proof)?;
        self.keys.insert((group.id, new_epoch), key);
        Ok(updated)
    }

    pub fn files(&self, group: &GroupInfo) -> Result<Vec<FileEntry>> {
        let proof = zk::membership_proof(
            &self.identity,
            &group.members,
            &common::list_files_message(group.id),
        )?;
        self.api.list_files(group.id, proof)
    }

    /// Encrypts (with the current key) and uploads a file.
    pub fn upload(&mut self, group: &GroupInfo, name: &str, plaintext: &[u8]) -> Result<()> {
        let epoch = group.key_epoch;
        let key = self.group_key(group, epoch)?;
        let blob = crypto::encrypt_file(&key, group.id, name, plaintext)?;
        let message = common::upload_message(group.id, name, epoch, &blob);
        let proof = zk::membership_proof(&self.identity, &group.members, &message)?;
        self.api.upload(group.id, name, epoch, &blob, proof)
    }

    /// Downloads and decrypts a file (with the key of the epoch it was
    /// uploaded in).
    pub fn download(&mut self, group: &GroupInfo, name: &str) -> Result<Vec<u8>> {
        let proof = zk::membership_proof(
            &self.identity,
            &group.members,
            &common::download_message(group.id, name),
        )?;
        let (epoch, blob) = self.api.download(group.id, name, proof)?;
        let key = self.group_key(group, epoch)?;
        crypto::decrypt_file(&key, group.id, name, &blob)
    }

    /// Any member can delete a file.
    pub fn delete_file(&self, group: &GroupInfo, name: &str) -> Result<()> {
        let proof = zk::membership_proof(
            &self.identity,
            &group.members,
            &common::delete_file_message(group.id, name),
        )?;
        self.api.delete_file(group.id, name, proof)
    }
}
