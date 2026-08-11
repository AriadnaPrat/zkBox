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



pub fn main_screen() {
    let title = Line::from(" Counter App dddd Tutorial ".bold());
    let instructions = Line::from(vec![
        "Init Session".into(),
        "<S>".blue().bold(),
        " Quit ".into(),
        "<Q> ".blue().bold(),
    ]);

    let outer_layout = Layout::default()
    .direction(Direction::Vertical)
    .constraints(vec![
        Constraint::Percentage(50),
        Constraint::Percentage(50),
    ])
    .split(f.area());

    let inner_layout = Layout::default()
        .direction(Direction::Horizontal)
        .constraints(vec![
            Constraint::Percentage(50),
            Constraint::Percentage(50),
        ])
        .split(outer_layout[1]);

    frame.render_widget(
        Paragraph::new("outer 0")
            .block(Block::new().borders(Borders::ALL)),
        outer_layout[0]);
    frame.render_widget(
        Paragraph::new("outer 1")
            .block(Block::new().borders(Borders::ALL)),
        outer_layout[1]);
    frame.render_widget(
        Paragraph::new("inner 0")
            .block(Block::new().borders(Borders::ALL)),
        inner_layout[0]);
    frame.render_widget(
        Paragraph::new("inner 1")
            .block(Block::new().borders(Borders::ALL)),
        inner_layout[1]);
}