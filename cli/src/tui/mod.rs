//! Terminal UI.
//!
//! Screens:
//! - Home: shows your identity commitment and the main menu.
//! - Group list: groups you own, or groups you've been added to.
//! - Group: members and files of one group; upload, download and delete
//!   files, add and remove members.
//! - Input: one-line text prompt (group name, commitment, file path).
//! - Confirm: yes/no question before deleting a file or removing a member.
//!
//! Slow operations (generating a ZK proof, network calls) are queued in
//! `pending` and run right after a frame showing "working..." is drawn.
//! The actual work (proofs, encryption) lives in [`crate::session`].

mod views;

use std::io;
use std::path::PathBuf;

use common::{FileEntry, GroupInfo};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};
use ratatui::DefaultTerminal;

use crate::api::Api;
use crate::file;
use crate::identity::IdentityUser;
use crate::session::Session;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListKind {
    Owned,
    Joined,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputPurpose {
    GroupName,
    MemberCommitment,
    UploadPath,
}

/// Which list of the group screen has the cursor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    Files,
    Members,
}

/// A destructive action waiting for a yes/no.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirm {
    DeleteFile(String),
    RemoveMember(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Screen {
    Home,
    GroupList(ListKind),
    Group,
    Input(InputPurpose),
    Confirm(Confirm),
}

/// A slow action waiting to run after the next frame.
#[derive(Debug, Clone)]
enum Action {
    LoadGroups(ListKind),
    OpenGroup(i32),
    RefreshGroup,
    CreateGroup(String),
    AddMember(String),
    Upload(PathBuf),
    Download(String),
    DeleteFile(String),
    RemoveMember(String),
}

pub struct App {
    pub screen: Screen,
    /// Screen to go back to when an input prompt is closed.
    pub previous: Screen,
    pub session: Session,
    /// Groups shown in the current list.
    pub groups: Vec<GroupInfo>,
    pub group_sel: usize,
    pub current: Option<GroupInfo>,
    pub files: Vec<FileEntry>,
    pub file_sel: usize,
    pub member_sel: usize,
    pub pane: Pane,
    pub input: String,
    pub status: String,
    pub busy: bool,
    pending: Option<Action>,
    previous_for_input: Option<Screen>,
    exit: bool,
}

impl App {
    /// Loads the identity and publishes its public key if needed
    /// (the first time, this downloads a zkey and generates a proof).
    pub fn new() -> anyhow::Result<Self> {
        let session = Session::new(IdentityUser::new(), Api::from_env()?);
        let mut status = match session.ensure_registered() {
            Ok(()) => format!("Connected to {}", session.api.base()),
            Err(e) => format!("Could not connect to {}: {e:#}", session.api.base()),
        };
        if session.api.is_insecure() {
            status.push_str("  ·  Warning: not using HTTPS, traffic can be read on the network");
        }
        Ok(App {
            screen: Screen::Home,
            previous: Screen::Home,
            session,
            groups: Vec::new(),
            group_sel: 0,
            current: None,
            files: Vec::new(),
            file_sel: 0,
            member_sel: 0,
            pane: Pane::Files,
            input: String::new(),
            status,
            busy: false,
            pending: None,
            previous_for_input: None,
            exit: false,
        })
    }

    pub fn run(&mut self, terminal: &mut DefaultTerminal) -> io::Result<()> {
        while !self.exit {
            terminal.draw(|frame| views::draw(self, frame))?;
            if let Some(action) = self.pending.take() {
                self.perform(action);
                self.busy = false;
            } else {
                self.handle_events()?;
            }
        }
        Ok(())
    }

    fn queue(&mut self, action: Action, message: &str) {
        self.status = message.to_string();
        self.busy = true;
        self.pending = Some(action);
    }

    pub fn is_owner(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|g| g.owner_commitment == self.session.me())
    }

    // ------------------------------------------------------------------ input

    fn handle_events(&mut self) -> io::Result<()> {
        match event::read()? {
            Event::Key(key) if key.kind == KeyEventKind::Press => self.handle_key(key),
            Event::Paste(text) => {
                if matches!(self.screen, Screen::Input(_)) {
                    self.input.push_str(text.trim());
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_key(&mut self, key: KeyEvent) {
        match self.screen.clone() {
            Screen::Home => match key.code {
                KeyCode::Char('q') => self.exit = true,
                KeyCode::Char('1') => {
                    self.queue(Action::LoadGroups(ListKind::Owned), "Loading groups...")
                }
                KeyCode::Char('2') => {
                    self.queue(Action::LoadGroups(ListKind::Joined), "Loading groups...")
                }
                KeyCode::Char('3') => self.prompt(InputPurpose::GroupName),
                _ => {}
            },
            Screen::GroupList(kind) => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => self.screen = Screen::Home,
                KeyCode::Up => self.group_sel = self.group_sel.saturating_sub(1),
                KeyCode::Down if self.group_sel + 1 < self.groups.len() => self.group_sel += 1,
                KeyCode::Char('r') => self.queue(Action::LoadGroups(kind), "Loading groups..."),
                KeyCode::Enter => {
                    if let Some(g) = self.groups.get(self.group_sel) {
                        let id = g.id;
                        self.previous = self.screen.clone();
                        self.queue(Action::OpenGroup(id), "Opening group...");
                    }
                }
                _ => {}
            },
            Screen::Group => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    self.screen = match self.previous {
                        Screen::GroupList(_) => self.previous.clone(),
                        _ => Screen::Home,
                    }
                }
                KeyCode::Tab | KeyCode::Left | KeyCode::Right => {
                    self.pane = match self.pane {
                        Pane::Files => Pane::Members,
                        Pane::Members => Pane::Files,
                    }
                }
                KeyCode::Up => match self.pane {
                    Pane::Files => self.file_sel = self.file_sel.saturating_sub(1),
                    Pane::Members => self.member_sel = self.member_sel.saturating_sub(1),
                },
                KeyCode::Down => match self.pane {
                    Pane::Files if self.file_sel + 1 < self.files.len() => self.file_sel += 1,
                    Pane::Members if self.member_sel + 1 < self.member_count() => {
                        self.member_sel += 1
                    }
                    _ => {}
                },
                KeyCode::Char('r') => self.queue(Action::RefreshGroup, "Refreshing..."),
                KeyCode::Char('a') if self.is_owner() => {
                    self.prompt(InputPurpose::MemberCommitment)
                }
                KeyCode::Char('u') => self.prompt(InputPurpose::UploadPath),
                KeyCode::Char('d') => {
                    if let Some(name) = self.selected_file() {
                        self.queue(
                            Action::Download(name),
                            "Generating ZK proof and downloading...",
                        );
                    }
                }
                KeyCode::Char('x') | KeyCode::Delete => match self.pane {
                    Pane::Files => {
                        if let Some(name) = self.selected_file() {
                            self.screen = Screen::Confirm(Confirm::DeleteFile(name));
                        }
                    }
                    Pane::Members => {
                        if let Some(m) = self.selected_member() {
                            if !self.is_owner() {
                                self.status = "Only the owner can remove members".into();
                            } else if m == self.session.me() {
                                self.status =
                                    "You own this group: you can't remove yourself".into();
                            } else {
                                self.screen = Screen::Confirm(Confirm::RemoveMember(m));
                            }
                        }
                    }
                },
                _ => {}
            },
            Screen::Confirm(what) => match key.code {
                KeyCode::Char('y') | KeyCode::Char('Y') => {
                    self.screen = Screen::Group;
                    match what {
                        Confirm::DeleteFile(name) => self.queue(
                            Action::DeleteFile(name),
                            "Generating ZK proof and deleting...",
                        ),
                        Confirm::RemoveMember(m) => self.queue(
                            Action::RemoveMember(m),
                            "Removing the member and rotating the group key...",
                        ),
                    }
                }
                KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                    self.screen = Screen::Group
                }
                _ => {}
            },
            Screen::Input(purpose) => match key.code {
                KeyCode::Esc => self.close_prompt(),
                KeyCode::Backspace => {
                    self.input.pop();
                }
                KeyCode::Char(c) => self.input.push(c),
                KeyCode::Enter => {
                    let value = self.input.trim().to_string();
                    if value.is_empty() {
                        return;
                    }
                    self.close_prompt();
                    let (action, msg) = match purpose {
                        InputPurpose::GroupName => (
                            Action::CreateGroup(value),
                            "Generating ZK proof and creating the group...",
                        ),
                        InputPurpose::MemberCommitment => (
                            Action::AddMember(value),
                            "Generating ZK proof and adding member...",
                        ),
                        InputPurpose::UploadPath => (
                            Action::Upload(PathBuf::from(value.trim_matches('"'))),
                            "Encrypting, generating ZK proof and uploading...",
                        ),
                    };
                    self.queue(action, msg);
                }
                _ => {}
            },
        }
    }

    fn prompt(&mut self, purpose: InputPurpose) {
        if !matches!(self.screen, Screen::Input(_)) {
            self.previous_for_input = Some(self.screen.clone());
        }
        self.input.clear();
        self.screen = Screen::Input(purpose);
    }

    fn close_prompt(&mut self) {
        self.screen = self.previous_for_input.take().unwrap_or(Screen::Home);
    }

    // --------------------------------------------------------------- actions

    fn perform(&mut self, action: Action) {
        let result = match action {
            Action::LoadGroups(kind) => self.load_groups(kind),
            Action::OpenGroup(id) => self.open_group(id),
            Action::RefreshGroup => self.refresh_group(),
            Action::CreateGroup(name) => self.create_group(&name),
            Action::AddMember(commitment) => self.add_member(&commitment),
            Action::Upload(path) => self.upload(&path),
            Action::Download(name) => self.download(&name),
            Action::DeleteFile(name) => self.delete_file(&name),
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
        self.status = format!("Group #{}: {}", group.id, group.name);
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
        let (group, ()) = self.fresh_on_stale_root(group, |s, g| s.upload(g, &name, &content))?;
        // Same size as the server stores: nonce + ciphertext + tag.
        let entry = FileEntry {
            name: name.clone(),
            size: content.len() as i64 + 40,
            key_epoch: group.key_epoch,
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

    pub fn member_count(&self) -> usize {
        self.current.as_ref().map_or(0, |g| g.members.len())
    }

    fn selected_file(&self) -> Option<String> {
        self.files.get(self.file_sel).map(|f| f.name.clone())
    }

    fn selected_member(&self) -> Option<String> {
        self.current
            .as_ref()
            .and_then(|g| g.members.get(self.member_sel).cloned())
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

    fn current_group(&self) -> anyhow::Result<GroupInfo> {
        self.current
            .clone()
            .ok_or_else(|| anyhow::anyhow!("no group is open"))
    }

    fn current_id(&self) -> anyhow::Result<i32> {
        self.current
            .as_ref()
            .map(|g| g.id)
            .ok_or_else(|| anyhow::anyhow!("no group is open"))
    }
}
