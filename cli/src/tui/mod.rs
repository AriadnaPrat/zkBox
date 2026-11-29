use std::io;
use std::option::Option::Some;
mod main_screen;

use main_screen::main_screen;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};
use ratatui::{
    buffer::Buffer,
    layout::{Rect, Constraint, Direction, Layout},
    style::Stylize,
    symbols::border,
    text::{Line, Text},
    widgets::{Block, Borders, Paragraph, Widget},
    DefaultTerminal, Frame,
};

use crate::identity::IdentityUser;

#[derive(Debug, Default)]
enum Screen {
    #[default]
    Home,
    MyGroups,
    GroupsJoined,
    CreateGroup,
    GroupChosen,
}

#[derive(Debug, Default)]
pub struct App {
    state: Screen,
    identity: Option<IdentityUser>,
    exit: bool,
}

impl App {
    pub fn run(&mut self, terminal: &mut DefaultTerminal) -> io::Result<()> {
        self.state = Screen::Home;

        while !self.exit {
            terminal.draw(|frame| self.draw(frame))?;
            self.handle_events()?;
        }

        Ok(())
    }

    fn draw(&self, frame: &mut Frame) {
        match self.state {
            Screen::Home => main_screen(frame),
            Screen::MyGroups => todo!(),
            Screen::GroupsJoined => todo!(),
            Screen::CreateGroup => todo!(),
            Screen::GroupChosen => todo!(),
        }
    }

    fn handle_events(&mut self) -> io::Result<()> {
        match event::read()? {
            Event::Key(key_event) if key_event.kind == KeyEventKind::Press => {
                self.handle_key_event(key_event)
            }
            _ => {}
        };

        Ok(())
    }

    fn handle_key_event(&mut self, key_event: KeyEvent) {
        match key_event.code {
            KeyCode::Char('q') => self.exit(),
            KeyCode::Char('s') => self.session().expect("REASON"),
            _ => {}
        }
    }

    fn exit(&mut self) {
        self.exit = true;
    }

    fn session(&mut self) -> anyhow::Result<()> {
        self.identity = Some(IdentityUser::new());
        Ok(())
    }
}

