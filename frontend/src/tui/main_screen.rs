use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind};
use ratatui::{
    Frame,
    buffer::Buffer,
    layout::{Rect, Constraint, Direction, Layout},
    style::Stylize,
    symbols::border,
    text::{Line, Text},
    widgets::{Block, Borders, Paragraph, Widget},
    DefaultTerminal,
};


pub fn main_screen(frame: &mut Frame) {

    let title = Line::from(" Counter App Tutorial ".bold());
    let instructions = Line::from(vec![
        " Decrement ".into(),
        "<Left>".blue().bold(),
        " Increment ".into(),
        "<Right>".blue().bold(),
        " Quit ".into(),
        "<Q> ".blue().bold(),
    ]);

    
    let block = Block::bordered()
            .title(title.centered())
            .title_bottom(instructions.centered())
            .border_set(border::THICK);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(frame.area());

    let top_row = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[0]);

    let bottom_row = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[1]);

    frame.render_widget(
        Paragraph::new("cuadro 1").block(Block::new().borders(Borders::ALL)),
        top_row[0],
    );
    frame.render_widget(
        Paragraph::new("cuadro 2").block(Block::new().borders(Borders::ALL)),
        top_row[1],
    );
    frame.render_widget(
        Paragraph::new("cuadro 3").block(Block::new().borders(Borders::ALL)),
        bottom_row[0],
    );
    frame.render_widget(
        Paragraph::new("cuadro 4").block(Block::new().borders(Borders::ALL)),
        bottom_row[1],
    );
}