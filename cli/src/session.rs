//! Everything a user does against the server, with the proofs and the
//! encryption it needs. The TUI and the end-to-end test both use this.
//!
//! The server is not trusted. What it can't be allowed to decide is checked
//! against [`LocalState`]: who owns a group you joined (you verify it), who
//! the members of your groups are (the ones you added), which files you may
//! replace (your write tokens) and how new a file must be (versions seen).

use std::collections::{BTreeSet, HashMap};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use common::{FileEntry, GroupInfo, MemberKey, UploadFileRequest, WrappedKey};
use semaphore::baby_jubjub::EdwardsAffine;

use crate::api::Api;
use crate::crypto::{self, GroupKey};
use crate::identity::IdentityUser;
use crate::state::LocalState;
use crate::zk;

pub struct Session {
    pub identity: IdentityUser,
    pub api: Api,
    state: LocalState,
    /// Group keys already unwrapped, by (group id, epoch).
    keys: HashMap<(i32, i32), GroupKey>,
}

fn short(commitment: &str) -> String {
    if commitment.len() <= 20 {
        commitment.to_string()
    } else {
        format!(
            "{}…{}",
            &commitment[..10],
            &commitment[commitment.len() - 8..]
        )
    }
}

impl Session {
    /// A session that keeps its [`LocalState`] next to the identity.
    pub fn new(identity: IdentityUser, api: Api) -> Result<Self> {
        let state = LocalState::for_identity(identity.get_commitment())?;
        Ok(Self::with_state(identity, api, state))
    }

    pub fn with_state(identity: IdentityUser, api: Api, state: LocalState) -> Self {
        Session {
            identity,
            api,
            state,
            keys: HashMap::new(),
        }
    }

    pub fn me(&self) -> &str {
        self.identity.get_commitment()
    }

    fn server(&self) -> String {
        self.api.base().to_string()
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
        if group.owner_commitment != self.me() {
            bail!("the server created the group with another owner");
        }
        let server = self.server();
        self.state
            .set_members(&server, group.id, vec![self.me().to_string()])?;
        self.keys.insert((group.id, 0), key);
        Ok(group)
    }

    // ------------------------------------------------------------- owners

    /// True if we own the group, or checked who its owner is.
    pub fn owner_verified(&self, group: &GroupInfo) -> bool {
        group.owner_commitment == self.me()
            || self.state.owner(&self.server(), group.id) == Some(group.owner_commitment.as_str())
    }

    /// Checks the owner's commitment, which they gave you themselves, against
    /// the one the server reports, and remembers it.
    pub fn verify_owner(&mut self, group: &GroupInfo, owner_commitment: &str) -> Result<()> {
        let owner_commitment = owner_commitment.trim();
        if owner_commitment != group.owner_commitment {
            bail!(
                "that's not the owner the server reports for this group ({}). Either the \
                 commitment you were given is wrong, or the server is lying: don't use this group",
                short(&group.owner_commitment)
            );
        }
        let server = self.server();
        self.state.set_owner(&server, group.id, owner_commitment)
    }

    /// The group key of `epoch`, unwrapped with our identity.
    pub fn group_key(&mut self, group: &GroupInfo, epoch: i32) -> Result<GroupKey> {
        if let Some(key) = self.keys.get(&(group.id, epoch)) {
            return Ok(*key);
        }
        // A key "from the owner" is only worth something if that's the real
        // owner: otherwise the server could have made it, and read our files.
        if !self.owner_verified(group) {
            bail!(
                "you haven't verified who owns this group: ask the owner for their commitment \
                 and check it (key v)"
            );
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

    // ------------------------------------------------------------ members

    /// The members of a group we own, as *we* know them, after checking that
    /// the server reports the same ones. Group keys only go to these.
    fn known_members(&mut self, group: &GroupInfo) -> Result<Vec<String>> {
        let server = self.server();
        let Some(known) = self.state.members(&server, group.id) else {
            // A group from before the CLI kept this list: start from what the
            // server says (the only time we have to believe it).
            self.state
                .set_members(&server, group.id, group.members.clone())?;
            return Ok(group.members.clone());
        };
        let known_set: BTreeSet<&str> = known.iter().map(String::as_str).collect();
        let reported: BTreeSet<&str> = group.members.iter().map(String::as_str).collect();
        let extra: Vec<String> = reported.difference(&known_set).map(|m| short(m)).collect();
        if !extra.is_empty() {
            bail!(
                "the server lists member(s) you never added: {}. Not sharing the group key with them",
                extra.join(", ")
            );
        }
        let missing: Vec<String> = known_set.difference(&reported).map(|m| short(m)).collect();
        if !missing.is_empty() {
            bail!(
                "the server is missing member(s) you added: {}",
                missing.join(", ")
            );
        }
        Ok(known.to_vec())
    }

    /// Owner only: adds `member` and shares every group key so far with them.
    pub fn add_member(&mut self, group: &GroupInfo, member: &str) -> Result<GroupInfo> {
        if group.owner_commitment != self.me() {
            bail!("only the owner can add members");
        }
        zk::commitment_to_element(member)?;
        let mut members = self.known_members(group)?;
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
        let updated = self.api.add_member(group.id, member, wrapped_keys, proof)?;
        members.push(member.to_string());
        let server = self.server();
        self.state.set_members(&server, group.id, members)?;
        Ok(updated)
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
        let members = self.known_members(group)?;
        if !members.iter().any(|m| m == member) {
            bail!("that identity isn't a member of this group");
        }
        let remaining: Vec<String> = members.into_iter().filter(|m| m != member).collect();
        let new_epoch = group.key_epoch + 1;
        let key = crypto::new_group_key();
        let mut wrapped_keys = Vec::new();
        for m in &remaining {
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
        let server = self.server();
        self.state.set_members(&server, group.id, remaining)?;
        self.keys.insert((group.id, new_epoch), key);
        Ok(updated)
    }

    // -------------------------------------------------------------- files

    pub fn files(&self, group: &GroupInfo) -> Result<Vec<FileEntry>> {
        let proof = zk::membership_proof(
            &self.identity,
            &group.members,
            &common::list_files_message(group.id),
        )?;
        self.api.list_files(group.id, proof)
    }

    /// Encrypts (with the current key) and uploads a file. `current` is the
    /// file as listed, to replace it (only possible if we uploaded it), or
    /// `None` for a new file. Returns the version uploaded.
    pub fn upload(
        &mut self,
        group: &GroupInfo,
        name: &str,
        plaintext: &[u8],
        current: Option<&FileEntry>,
    ) -> Result<i32> {
        let server = self.server();
        let version = current.map_or(1, |f| f.version + 1);
        let my_token = self
            .state
            .write_token(&server, group.id, name)
            .map(String::from);
        let (token, write_token) = match (current, my_token) {
            // Replacing our own file: keep its token.
            (Some(_), Some(t)) => (t.clone(), Some(t)),
            // Files from before tokens can be replaced by any member.
            (Some(f), None) if f.version == 0 => (new_token(), None),
            (Some(_), None) => bail!("only whoever uploaded '{name}' can replace it"),
            (None, _) => (new_token(), None),
        };
        let token_hash = common::write_token_hash(&token);

        let epoch = group.key_epoch;
        let key = self.group_key(group, epoch)?;
        let blob = crypto::encrypt_file(&key, group.id, name, version, plaintext)?;
        let message = common::upload_message(group.id, name, epoch, version, &token_hash, &blob);
        let proof = zk::membership_proof(&self.identity, &group.members, &message)?;
        let req = UploadFileRequest {
            name: name.into(),
            key_epoch: epoch,
            version,
            write_token_hash: token_hash,
            write_token,
            content: BASE64.encode(&blob),
            proof,
        };
        self.api.upload(group.id, &req)?;
        self.state
            .uploaded(&server, group.id, name, version, &token)?;
        Ok(version)
    }

    /// Downloads and decrypts a file (with the key of the epoch it was
    /// uploaded in). Fails if the server hands out an older version than one
    /// we've already seen.
    pub fn download(&mut self, group: &GroupInfo, name: &str) -> Result<Vec<u8>> {
        let proof = zk::membership_proof(
            &self.identity,
            &group.members,
            &common::download_message(group.id, name),
        )?;
        let (file, blob) = self.api.download(group.id, name, proof)?;
        let server = self.server();
        if let Some(seen) = self.state.seen_version(&server, group.id, name)
            && file.version < seen
        {
            bail!(
                "the server returned version {} of '{name}', but you've already seen version \
                 {seen}: it may be handing out old content",
                file.version
            );
        }
        let key = self.group_key(group, file.key_epoch)?;
        // The version is authenticated, so the server can't fake it.
        let plaintext = crypto::decrypt_file(&key, group.id, name, file.version, &blob)?;
        self.state
            .note_version(&server, group.id, name, file.version)?;
        Ok(plaintext)
    }

    /// Deletes a file: ours (with its write token), or any if we own the group.
    pub fn delete_file(&mut self, group: &GroupInfo, name: &str) -> Result<()> {
        let server = self.server();
        let message = common::delete_file_message(group.id, name);
        let token = self
            .state
            .write_token(&server, group.id, name)
            .map(String::from);
        match token {
            Some(token) => {
                let proof = zk::membership_proof(&self.identity, &group.members, &message)?;
                self.api.delete_file(group.id, name, Some(token), proof)?;
            }
            None if group.owner_commitment == self.me() => {
                let proof = zk::owner_proof(&self.identity, &message)?;
                self.api.delete_file(group.id, name, None, proof)?;
            }
            None => bail!("only whoever uploaded '{name}', or the group owner, can delete it"),
        }
        self.state.forget_file(&server, group.id, name)
    }

    /// True if we can replace or delete this file.
    pub fn can_modify(&self, group: &GroupInfo, file: &FileEntry) -> bool {
        file.version == 0
            || group.owner_commitment == self.me()
            || self
                .state
                .write_token(&self.server(), group.id, &file.name)
                .is_some()
    }
}

/// A fresh random write token.
fn new_token() -> String {
    hex::encode(rand::random::<[u8; 32]>())
}
