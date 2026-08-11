mod main_screen;
use main_screen;
use semaphore::identity::Identity;
use std::io;


use crate::tui::main_screen::main_screen;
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

#[derive(Debug, Default)]
enum Screen {
    Home,
    myGroups,
    groupsJoined,
    createGroup,
    groupChosen,
}

#[derive(Debug, Default)]
pub struct App {
    state: Screen,
    identity: Identity,
    exit: bool,
}

impl App {

    /// runs the application's main loop until the user quits
    pub fn run(&mut self, terminal: &mut DefaultTerminal) -> io::Result<()> {
        self.state = Screen::Home;

        while !self.exit {
            terminal.draw(|frame| self.draw(frame))?;
            self.handle_events()?;
        }
        Ok(())
    }

    fn draw(&self, frame: &mut Frame) {
        frame.render_widget(self, frame.area());
    }

    fn handle_events(&mut self) -> io::Result<()> {
        match event::read()? {
            // it's important to check that the event is a key press event as
            // crossterm also emits key release and repeat events on Windows.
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
            //KeyCode::Char('c') => self.createGroup(),
            //KeyCode::Char('a') => self.addGroup(),
            _ => {}
        }
    }

    fn exit(&mut self) {
        self.exit = true;
    }

    fn session(&mut self) -> anyhow::Result<()> {
        let (identity, _) = Identity::init_session()?;
        self.identity = identity;
        Ok(())
    }
}

impl Widget for &App {
    fn render(self, area: Rect, buf: &mut Buffer) {

        match self.state {
            Screen::Home => main_screen(),
            Screen::myGroups => todo!(),
            Screen::groupsJoined => todo!(),
            Screen::createGroup => todo!(),
            Screen::groupChosen => todo!(),
        }
    }
}