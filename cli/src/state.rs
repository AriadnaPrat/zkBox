//! What this CLI knows on its own, so it doesn't have to believe the server:
//!
//! - **Verified owners** of the groups you joined. You check the owner's
//!   commitment yourself (they give it to you, like you give them yours).
//!   Without that, a server could pose as the owner of a group and hand you
//!   a group key it knows, and then read everything you upload.
//! - **The members you added** to the groups you own. When you share a group
//!   key, it only goes to them, even if the server lists someone else.
//! - **Write tokens** of the files you uploaded (to replace or delete them).
//! - **The newest version seen** of each file, to notice if the server hands
//!   out an older one.
//!
//! It's a JSON file next to the identity, one per identity and server:
//! `<config dir>/zkbox/state-<id>.json`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
struct Data {
    /// "server#group" -> owner commitment you verified.
    #[serde(default)]
    owners: BTreeMap<String, String>,
    /// "server#group" -> members you added (owner included), for groups you own.
    #[serde(default)]
    members: BTreeMap<String, Vec<String>>,
    /// "server#group#file" -> write token.
    #[serde(default)]
    write_tokens: BTreeMap<String, String>,
    /// "server#group#file" -> newest version seen.
    #[serde(default)]
    versions: BTreeMap<String, i32>,
}

#[derive(Debug)]
pub struct LocalState {
    /// `None`: kept in memory only (tests).
    path: Option<PathBuf>,
    data: Data,
}

fn group_key(server: &str, group_id: i32) -> String {
    format!("{server}#{group_id}")
}

fn file_key(server: &str, group_id: i32, name: &str) -> String {
    format!("{server}#{group_id}#{name}")
}

impl LocalState {
    /// Nothing is saved to disk.
    pub fn in_memory() -> Self {
        LocalState {
            path: None,
            data: Data::default(),
        }
    }

    /// The state file of the identity `commitment`.
    pub fn for_identity(commitment: &str) -> Result<Self> {
        let Some(dir) = dirs::config_dir() else {
            return Ok(Self::in_memory());
        };
        let id = &common::digest32(commitment.as_bytes())[..16];
        Self::load(dir.join("zkbox").join(format!("state-{id}.json")))
    }

    pub fn load(path: PathBuf) -> Result<Self> {
        let data = match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text)
                .with_context(|| format!("{} is corrupted", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Data::default(),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        Ok(LocalState {
            path: Some(path),
            data,
        })
    }

    fn save(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Write a new file and move it into place, so a crash can't leave
        // half a file behind.
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(&self.data)?)?;
        crate::identity::restrict_permissions(&tmp);
        std::fs::rename(&tmp, path).with_context(|| format!("cannot save {}", path.display()))?;
        Ok(())
    }

    pub fn owner(&self, server: &str, group_id: i32) -> Option<&str> {
        self.data
            .owners
            .get(&group_key(server, group_id))
            .map(String::as_str)
    }

    pub fn set_owner(&mut self, server: &str, group_id: i32, owner: &str) -> Result<()> {
        self.data
            .owners
            .insert(group_key(server, group_id), owner.to_string());
        self.save()
    }

    pub fn members(&self, server: &str, group_id: i32) -> Option<&[String]> {
        self.data
            .members
            .get(&group_key(server, group_id))
            .map(Vec::as_slice)
    }

    pub fn set_members(&mut self, server: &str, group_id: i32, members: Vec<String>) -> Result<()> {
        self.data
            .members
            .insert(group_key(server, group_id), members);
        self.save()
    }

    pub fn write_token(&self, server: &str, group_id: i32, name: &str) -> Option<&str> {
        self.data
            .write_tokens
            .get(&file_key(server, group_id, name))
            .map(String::as_str)
    }

    pub fn seen_version(&self, server: &str, group_id: i32, name: &str) -> Option<i32> {
        self.data
            .versions
            .get(&file_key(server, group_id, name))
            .copied()
    }

    /// Records that we've seen `version` of a file (keeps the highest).
    pub fn note_version(
        &mut self,
        server: &str,
        group_id: i32,
        name: &str,
        version: i32,
    ) -> Result<()> {
        let seen = self
            .data
            .versions
            .entry(file_key(server, group_id, name))
            .or_insert(version);
        if version >= *seen {
            *seen = version;
            self.save()?;
        }
        Ok(())
    }

    /// After uploading `version` of a file protected by `token`.
    pub fn uploaded(
        &mut self,
        server: &str,
        group_id: i32,
        name: &str,
        version: i32,
        token: &str,
    ) -> Result<()> {
        let key = file_key(server, group_id, name);
        self.data
            .write_tokens
            .insert(key.clone(), token.to_string());
        self.data.versions.insert(key, version);
        self.save()
    }

    /// After deleting a file: a new one with that name starts at version 1 again.
    pub fn forget_file(&mut self, server: &str, group_id: i32, name: &str) -> Result<()> {
        let key = file_key(server, group_id, name);
        self.data.write_tokens.remove(&key);
        self.data.versions.remove(&key);
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn survives_a_reload() {
        let dir = std::env::temp_dir().join(format!(
            "zkbox-state-test-{}",
            hex::encode(rand::random::<[u8; 8]>())
        ));
        let path = dir.join("state.json");
        let mut state = LocalState::load(path.clone()).unwrap();
        state.set_owner("s", 1, "owner").unwrap();
        state
            .set_members("s", 1, vec!["a".into(), "b".into()])
            .unwrap();
        state.uploaded("s", 1, "f.txt", 3, "tok").unwrap();
        state.note_version("s", 1, "f.txt", 2).unwrap(); // older: ignored

        let state = LocalState::load(path).unwrap();
        assert_eq!(state.owner("s", 1), Some("owner"));
        assert_eq!(state.owner("other-server", 1), None);
        assert_eq!(state.members("s", 1).unwrap(), ["a", "b"]);
        assert_eq!(state.write_token("s", 1, "f.txt"), Some("tok"));
        assert_eq!(state.seen_version("s", 1, "f.txt"), Some(3));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
