//! The slow actions queued by `input`: each one talks to the server through
//! the [`Session`] and updates what the screens show.

use common::{FileEntry, GroupInfo};

use super::{Action, App, ListKind, Pane, Screen};
use crate::file;
use crate::session::Session;

impl App {
    pub(super) fn perform(&mut self, action: Action) {
        let result = match action {
            Action::LoadGroups(kind) => self.load_groups(kind),
            Action::OpenGroup(id) => self.open_group(id),
            Action::RefreshGroup => self.refresh_group(),
            Action::CreateGroup(name) => self.create_group(&name),
            Action::AddMember(commitment) => self.add_member(&commitment),
            Action::Upload(path) => self.upload(&path),
            Action::Download(name) => self.download(&name),
            Action::DeleteFile(name) => self.delete_file(&name),
            Action::VerifyOwner(owner) => self.verify_owner(&owner),
            Action::RemoveMember(m) => self.remove_member(&m),
        };
        if let Err(e) = result {
            self.status = format!("Error: {e:#}");
        }
    }

    fn load_groups(&mut self, kind: ListKind) -> anyhow::Result<()> {
        let me = self.session.me().to_string();
        self.groups = self
            .session
            .groups()?
            .into_iter()
            .filter(|g| (g.owner_commitment == me) == (kind == ListKind::Owned))
            .collect();
        self.group_sel = self.group_sel.min(self.groups.len().saturating_sub(1));
        self.screen = Screen::GroupList(kind);
        self.status = format!("{} group(s)", self.groups.len());
        Ok(())
    }

    // Every proof costs time, so the actions below reuse the group info the
    // CLI already has instead of asking the server again (which needs one
    // more proof). If the group changed meanwhile (a member was added, so the
    // Merkle root is different), the server rejects the proof: we then fetch
    // the group once and retry. `r` always fetches it fresh.

    /// Opens a group from the list: one proof (to list its files).
    fn open_group(&mut self, id: i32) -> anyhow::Result<()> {
        let group = match self.groups.iter().find(|g| g.id == id) {
            Some(g) => g.clone(),
            None => self.session.group(id)?,
        };
        self.show_group(group)
    }

    /// `r`: fetches the group again (two proofs: the group, then its files).
    fn refresh_group(&mut self) -> anyhow::Result<()> {
        let group = self.session.group(self.current_id()?)?;
        self.show_group(group)
    }

    fn show_group(&mut self, group: GroupInfo) -> anyhow::Result<()> {
        let (group, files) = self.fresh_on_stale_root(group, |s, g| s.files(g))?;
        self.files = files;
        self.file_sel = self.file_sel.min(self.files.len().saturating_sub(1));
        self.member_sel = self.member_sel.min(group.members.len().saturating_sub(1));
        self.status = if self.session.owner_verified(&group) {
            format!("Group #{}: {}", group.id, group.name)
        } else {
            "You haven't verified who owns this group yet: ask the owner for their \
             commitment and press v"
                .into()
        };
        self.current = Some(group);
        self.screen = Screen::Group;
        Ok(())
    }

    fn create_group(&mut self, name: &str) -> anyhow::Result<()> {
        // The server returns the new group, and it has no files yet:
        // nothing else to fetch.
        let group = self.session.create_group(name)?;
        let id = group.id;
        self.previous = Screen::Home;
        self.files.clear();
        self.file_sel = 0;
        self.member_sel = 0;
        self.pane = Pane::Files;
        self.current = Some(group);
        self.screen = Screen::Group;
        self.status = format!("Group '{name}' created with id {id}");
        Ok(())
    }

    fn add_member(&mut self, commitment: &str) -> anyhow::Result<()> {
        let group = self.current_group()?;
        // The server answers with the updated group (new member, new root).
        self.current = Some(self.session.add_member(&group, commitment)?);
        self.status = "Member added (the group key was shared with them)".into();
        Ok(())
    }

    fn upload(&mut self, path: &std::path::Path) -> anyhow::Result<()> {
        let (name, content) = file::read_for_upload(path)?;
        let group = self.current_group()?;
        let current = self.files.iter().find(|f| f.name == name).cloned();
        let (group, version) =
            self.fresh_on_stale_root(group, |s, g| s.upload(g, &name, &content, current.as_ref()))?;
        // Same size as the server stores: nonce + ciphertext + tag.
        let entry = FileEntry {
            name: name.clone(),
            size: content.len() as i64 + 40,
            key_epoch: group.key_epoch,
            version,
        };
        match self.files.iter_mut().find(|f| f.name == name) {
            Some(f) => *f = entry,
            None => {
                self.files.push(entry);
                self.files.sort_by(|a, b| a.name.cmp(&b.name));
            }
        }
        self.current = Some(group);
        self.status = format!("Uploaded '{name}' (encrypted)");
        Ok(())
    }

    fn download(&mut self, name: &str) -> anyhow::Result<()> {
        let group = self.current_group()?;
        let (group, content) = self.fresh_on_stale_root(group, |s, g| s.download(g, name))?;
        let saved = file::save_download(group.id, name, &content)?;
        self.current = Some(group);
        self.status = format!("Saved to {}", saved.display());
        Ok(())
    }

    fn verify_owner(&mut self, owner: &str) -> anyhow::Result<()> {
        let group = self.current_group()?;
        self.session.verify_owner(&group, owner)?;
        self.status = "Owner verified: you can now use this group's files".into();
        Ok(())
    }

    fn delete_file(&mut self, name: &str) -> anyhow::Result<()> {
        let group = self.current_group()?;
        let (group, ()) = self.fresh_on_stale_root(group, |s, g| s.delete_file(g, name))?;
        self.files.retain(|f| f.name != name);
        self.file_sel = self.file_sel.min(self.files.len().saturating_sub(1));
        self.current = Some(group);
        self.status = format!("Deleted '{name}'");
        Ok(())
    }

    fn remove_member(&mut self, member: &str) -> anyhow::Result<()> {
        let group = self.current_group()?;
        let (_, updated) = self.fresh_on_stale_root(group, |s, g| s.remove_member(g, member))?;
        self.member_sel = self.member_sel.min(updated.members.len().saturating_sub(1));
        self.status = format!(
            "Member removed. New group key (epoch {}) shared with the {} remaining member(s)",
            updated.key_epoch,
            updated.members.len()
        );
        self.current = Some(updated);
        Ok(())
    }

    /// Runs `action` with the group we have. If the server says the proof is
    /// for an old Merkle root, fetches the group once and runs it again.
    /// Returns the group that worked, so the caller can keep it.
    fn fresh_on_stale_root<T>(
        &mut self,
        group: GroupInfo,
        mut action: impl FnMut(&mut Session, &GroupInfo) -> anyhow::Result<T>,
    ) -> anyhow::Result<(GroupInfo, T)> {
        match action(&mut self.session, &group) {
            Ok(value) => Ok((group, value)),
            Err(e) if format!("{e:#}").contains("another Merkle root") => {
                let fresh = self.session.group(group.id)?;
                let value = action(&mut self.session, &fresh)?;
                Ok((fresh, value))
            }
            Err(e) => Err(e),
        }
    }
}
