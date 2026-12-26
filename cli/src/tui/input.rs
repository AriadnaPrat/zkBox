//! Keyboard input: turns key presses into screen changes, or queues the
//! slow actions that `actions` runs.

use std::io;
use std::path::PathBuf;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};

use super::{Action, App, Confirm, InputPurpose, ListKind, Pane, Screen};

impl App {
    pub(super) fn handle_events(&mut self) -> io::Result<()> {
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
                KeyCode::Char('v') if !self.owner_verified() => {
                    self.prompt(InputPurpose::OwnerCommitment)
                }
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
                        InputPurpose::OwnerCommitment => {
                            (Action::VerifyOwner(value), "Checking the owner...")
                        }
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
}
