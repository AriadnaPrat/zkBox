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
//!
//! - `input`: keys -> screen changes and queued actions.
//! - `actions`: runs the queued actions.
//! - `views`: draws the screens.

mod actions;
mod input;
mod views;

use std::io;
use std::path::PathBuf;

use common::{FileEntry, GroupInfo};
use ratatui::DefaultTerminal;

use crate::api::Api;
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
    OwnerCommitment,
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
    VerifyOwner(String),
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
        let session = Session::new(IdentityUser::new(), Api::from_env()?)?;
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

    /// False for a joined group whose owner you haven't checked yet.
    pub fn owner_verified(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|g| self.session.owner_verified(g))
    }

    pub fn is_owner(&self) -> bool {
        self.current
            .as_ref()
            .is_some_and(|g| g.owner_commitment == self.session.me())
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
