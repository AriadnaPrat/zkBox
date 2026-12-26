//! Everything a user does against the server, with the proofs and the
//! encryption it needs. The TUI and the end-to-end test both use this.

use std::collections::HashMap;

use anyhow::{Context, Result, anyhow, bail};
use common::GroupInfo;
use semaphore::baby_jubjub::EdwardsAffine;

use crate::api::Api;
use crate::crypto::{self, GroupKey};
use crate::identity::IdentityUser;
use crate::zk;

pub struct Session {
    pub identity: IdentityUser,
    pub api: Api,
    /// Group keys already unwrapped, by group id.
    keys: HashMap<i32, GroupKey>,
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
        let wrapped = crypto::wrap_group_key(&self.identity, self.me(), my_point, &key)?;
        let proof = zk::owner_proof(
            &self.identity,
            &common::create_group_message(name, &wrapped),
        )?;
        let group = self.api.create_group(name, self.me(), wrapped, proof)?;
        self.keys.insert(group.id, key);
        Ok(group)
    }

    /// The group key, unwrapped with our identity.
    pub fn group_key(&mut self, group: &GroupInfo) -> Result<GroupKey> {
        if let Some(key) = self.keys.get(&group.id) {
            return Ok(*key);
        }
        let wrapped = group.my_wrapped_key.as_deref().ok_or_else(|| {
            anyhow!("this group has no key for you (it was created before encryption)")
        })?;
        let owner_point = self.point_of(&group.owner_commitment)?;
        let key = crypto::unwrap_group_key(
            &self.identity,
            &group.owner_commitment,
            owner_point,
            wrapped,
        )
        .context("cannot unwrap the group key")?;
        self.keys.insert(group.id, key);
        Ok(key)
    }

    /// Owner only: adds `member` and shares the group key with them.
    pub fn add_member(&mut self, group: &GroupInfo, member: &str) -> Result<GroupInfo> {
        if group.owner_commitment != self.me() {
            bail!("only the owner can add members");
        }
        zk::commitment_to_element(member)?;
        let key = self.group_key(group)?;
        let member_point = self.point_of(member)?;
        let wrapped = crypto::wrap_group_key(&self.identity, member, member_point, &key)?;
        let proof = zk::owner_proof(
            &self.identity,
            &common::add_member_message(group.id, member, &wrapped),
        )?;
        self.api.add_member(group.id, member, wrapped, proof)
    }

    pub fn files(&self, group: &GroupInfo) -> Result<Vec<String>> {
        let proof = zk::membership_proof(
            &self.identity,
            &group.members,
            &common::list_files_message(group.id),
        )?;
        self.api.list_files(group.id, proof)
    }

    /// Encrypts and uploads a file.
    pub fn upload(&mut self, group: &GroupInfo, name: &str, plaintext: &[u8]) -> Result<()> {
        let key = self.group_key(group)?;
        let blob = crypto::encrypt_file(&key, group.id, name, plaintext)?;
        let message = common::upload_message(group.id, name, &blob);
        let proof = zk::membership_proof(&self.identity, &group.members, &message)?;
        self.api.upload(group.id, name, &blob, proof)
    }

    /// Downloads and decrypts a file.
    pub fn download(&mut self, group: &GroupInfo, name: &str) -> Result<Vec<u8>> {
        let key = self.group_key(group)?;
        let proof = zk::membership_proof(
            &self.identity,
            &group.members,
            &common::download_message(group.id, name),
        )?;
        let blob = self.api.download(group.id, name, proof)?;
        crypto::decrypt_file(&key, group.id, name, &blob)
    }
}
