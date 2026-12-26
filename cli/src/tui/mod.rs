//! Terminal UI.
//!
//! Screens:
//! - Home: shows your identity commitment and the main menu.
//! - Group list: groups you own, or groups you've been added to.
//! - Group: members and files of one group; upload, download, add members.
//! - Input: one-line text prompt (group name, commitment, file path).
//!
//! Slow operations (generating a ZK proof, network calls) are queued in
//! `pending` and run right after a frame showing "working..." is drawn.
//! The actual work (proofs, encryption) lives in [`crate::session`].

mod views;

use std::io;
use std::path::PathBuf;

use common::GroupInfo;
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Screen {
    Home,
    GroupList(ListKind),
    Group,
    Input(InputPurpose),
}

/// A slow action waiting to run after the next frame.
#[derive(Debug, Clone)]
enum Action {
    LoadGroups(ListKind),
    OpenGroup(i32),
    CreateGroup(String),
    AddMember(String),
    Upload(PathBuf),
    Download(String),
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
    pub files: Vec<String>,
    pub file_sel: usize,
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
                KeyCode::Up => self.file_sel = self.file_sel.saturating_sub(1),
                KeyCode::Down if self.file_sel + 1 < self.files.len() => self.file_sel += 1,
                KeyCode::Char('r') => {
                    if let Some(id) = self.current.as_ref().map(|g| g.id) {
                        self.queue(Action::OpenGroup(id), "Refreshing...");
                    }
                }
                KeyCode::Char('a') if self.is_owner() => {
                    self.prompt(InputPurpose::MemberCommitment)
                }
                KeyCode::Char('u') => self.prompt(InputPurpose::UploadPath),
                KeyCode::Char('d') => {
                    if let Some(name) = self.files.get(self.file_sel).cloned() {
                        self.queue(
                            Action::Download(name),
                            "Generating ZK proof and downloading...",
                        );
                    }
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
            Action::CreateGroup(name) => self.create_group(&name),
            Action::AddMember(commitment) => self.add_member(&commitment),
            Action::Upload(path) => self.upload(&path),
            Action::Download(name) => self.download(&name),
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

    fn open_group(&mut self, id: i32) -> anyhow::Result<()> {
        let group = self.session.group(id)?;
        self.files = self.session.files(&group)?;
        self.file_sel = self.file_sel.min(self.files.len().saturating_sub(1));
        self.status = format!("Group #{id}: {}", group.name);
        self.current = Some(group);
        self.screen = Screen::Group;
        Ok(())
    }

    fn create_group(&mut self, name: &str) -> anyhow::Result<()> {
        let group = self.session.create_group(name)?;
        let id = group.id;
        self.previous = Screen::Home;
        self.open_group(id)?;
        self.status = format!("Group '{name}' created with id {id}");
        Ok(())
    }

    fn add_member(&mut self, commitment: &str) -> anyhow::Result<()> {
        let group = self.session.group(self.current_id()?)?;
        self.current = Some(self.session.add_member(&group, commitment)?);
        self.status = "Member added (the group key was shared with them)".into();
        Ok(())
    }

    fn upload(&mut self, path: &std::path::Path) -> anyhow::Result<()> {
        let id = self.current_id()?;
        // Always prove against the latest member list (the root may have changed).
        let group = self.session.group(id)?;
        let (name, content) = file::read_for_upload(path)?;
        self.session.upload(&group, &name, &content)?;
        self.open_group(id)?;
        self.status = format!("Uploaded '{name}' (encrypted)");
        Ok(())
    }

    fn download(&mut self, name: &str) -> anyhow::Result<()> {
        let id = self.current_id()?;
        let group = self.session.group(id)?;
        let content = self.session.download(&group, name)?;
        let saved = file::save_download(id, name, &content)?;
        self.status = format!("Saved to {}", saved.display());
        Ok(())
    }

    fn current_id(&self) -> anyhow::Result<i32> {
        self.current
            .as_ref()
            .map(|g| g.id)
            .ok_or_else(|| anyhow::anyhow!("no group is open"))
    }
}
