use ratatui::{
    Frame,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style, Stylize},
    symbols::border,
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
};

use super::{App, Confirm, InputPurpose, ListKind, Pane, Screen};

pub fn draw(app: &App, frame: &mut Frame) {
    let [body, status] = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(3)])
        .areas(frame.area());

    match &app.screen {
        Screen::Home => home(app, frame, body),
        Screen::GroupList(kind) => group_list(app, *kind, frame, body),
        Screen::Group => group(app, frame, body),
        Screen::Input(purpose) => {
            // Draw the screen behind the prompt, then the prompt on top.
            if app.current.is_some() && *purpose != InputPurpose::GroupName {
                group(app, frame, body);
            } else {
                home(app, frame, body);
            }
            input(app, *purpose, frame, body);
        }
        Screen::Confirm(what) => {
            group(app, frame, body);
            confirm(what, frame, body);
        }
    }

    let style = if app.busy {
        Style::new().fg(Color::Yellow)
    } else if app.status.starts_with("Error") || app.status.starts_with("Could not") {
        Style::new().fg(Color::Red)
    } else {
        Style::new().fg(Color::Green)
    };
    let text = if app.busy {
        format!("⏳ {}", app.status)
    } else {
        app.status.clone()
    };
    frame.render_widget(
        Paragraph::new(text)
            .style(style)
            .block(Block::bordered().title(" Status ")),
        status,
    );
}

fn keys(pairs: &[(&str, &str)]) -> Line<'static> {
    let mut spans = Vec::new();
    for (k, label) in pairs {
        spans.push(format!(" {label} ").into());
        spans.push(format!("<{k}>").blue().bold());
    }
    spans.push(" ".into());
    Line::from(spans)
}

fn home(app: &App, frame: &mut Frame, area: Rect) {
    let block = Block::bordered()
        .title(Line::from(" zkBox ".bold()).centered())
        .title_bottom(
            keys(&[
                ("1", "My groups"),
                ("2", "Joined groups"),
                ("3", "Create group"),
                ("q", "Quit"),
            ])
            .centered(),
        )
        .border_set(border::THICK);

    let text = vec![
        Line::from(
            "Your identity (commitment). Give it to a group owner so they can add you:".bold(),
        ),
        Line::from(""),
        Line::from(app.session.me().to_string().cyan()),
        Line::from(""),
        Line::from("Your private key never leaves this machine: every upload or download carries"),
        Line::from("a zero-knowledge proof (Semaphore) showing that you are a member of the"),
        Line::from("group without revealing who you are."),
        Line::from(""),
        Line::from("Files are encrypted on this machine with the group's key before upload:"),
        Line::from("the server only stores ciphertext."),
    ];
    frame.render_widget(
        Paragraph::new(text).wrap(Wrap { trim: false }).block(block),
        area,
    );
}

fn group_list(app: &App, kind: ListKind, frame: &mut Frame, area: Rect) {
    let title = match kind {
        ListKind::Owned => " My groups ",
        ListKind::Joined => " Joined groups ",
    };
    let block = Block::bordered()
        .title(Line::from(title.bold()).centered())
        .title_bottom(
            keys(&[
                ("↑↓", "Move"),
                ("Enter", "Open"),
                ("r", "Refresh"),
                ("Esc", "Back"),
            ])
            .centered(),
        )
        .border_set(border::THICK);

    if app.groups.is_empty() {
        let msg = match kind {
            ListKind::Owned => {
                "You haven't created any group yet. Press Esc, then 3 to create one."
            }
            ListKind::Joined => {
                "You aren't in any group yet. Give your commitment to a group owner."
            }
        };
        frame.render_widget(
            Paragraph::new(msg).wrap(Wrap { trim: true }).block(block),
            area,
        );
        return;
    }

    let items: Vec<ListItem> = app
        .groups
        .iter()
        .map(|g| {
            let owner = if g.owner_commitment == app.session.me() {
                "  (owner)"
            } else {
                ""
            };
            ListItem::new(format!(
                "#{:<4} {}  · {} member(s){owner}",
                g.id,
                g.name,
                g.members.len()
            ))
        })
        .collect();
    let mut state = ListState::default().with_selected(Some(app.group_sel));
    frame.render_stateful_widget(highlight(List::new(items).block(block)), area, &mut state);
}

fn group(app: &App, frame: &mut Frame, area: Rect) {
    let Some(g) = &app.current else { return };
    let mut hints = vec![("↑↓", "Move"), ("Tab", "Files/Members")];
    if !app.owner_verified() {
        hints.push(("v", "Verify owner"));
    }
    match app.pane {
        Pane::Files => hints.extend([("d", "Download"), ("u", "Upload"), ("x", "Delete")]),
        Pane::Members if app.is_owner() => hints.extend([("a", "Add"), ("x", "Remove")]),
        Pane::Members => {}
    }
    hints.extend([("r", "Refresh"), ("Esc", "Back")]);

    let outer = Block::bordered()
        .title(Line::from(format!(" #{} {} ", g.id, g.name).bold()).centered())
        .title_bottom(keys(&hints).centered())
        .border_set(border::THICK);
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let [info, lists] = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(6), Constraint::Min(3)])
        .areas(inner);
    let [files_area, members_area] = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .areas(lists);

    let role = if app.is_owner() { "owner" } else { "member" };
    let owner = if app.is_owner() {
        Span::raw("you").bold()
    } else if app.owner_verified() {
        Span::raw(format!("{} ✓ verified", short(&g.owner_commitment))).green()
    } else {
        Span::raw(format!(
            "{} NOT verified: press v and paste the commitment the owner gave you",
            short(&g.owner_commitment)
        ))
        .red()
        .bold()
    };
    let root = g.merkle_root.clone().unwrap_or_else(|| "—".into());
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(vec![Span::raw("Your role: "), Span::raw(role).bold()]),
            Line::from(vec![Span::raw("Owner: "), owner]),
            Line::from(vec![Span::raw("Merkle root: "), Span::raw(root).dim()]),
            Line::from(vec![
                Span::raw("Group key epoch: "),
                Span::raw(g.key_epoch.to_string()).dim(),
            ]),
        ])
        .wrap(Wrap { trim: true }),
        info,
    );

    let files: Vec<ListItem> = if app.files.is_empty() {
        vec![ListItem::new("(no files yet, press u to upload one)".dim())]
    } else {
        app.files
            .iter()
            .map(|f| ListItem::new(format!("{}  {}", f.name, size(f.size))))
            .collect()
    };
    let files_focused = app.pane == Pane::Files;
    let mut state = ListState::default()
        .with_selected((files_focused && !app.files.is_empty()).then_some(app.file_sel));
    frame.render_stateful_widget(
        highlight(List::new(files).block(pane_block(" Files ", files_focused))),
        files_area,
        &mut state,
    );

    let members: Vec<ListItem> = g
        .members
        .iter()
        .map(|m| {
            let mut label = short(m);
            if m == app.session.me() {
                label.push_str("  (you)");
            }
            if *m == g.owner_commitment {
                label.push_str("  ★");
            }
            ListItem::new(label)
        })
        .collect();
    let members_focused = app.pane == Pane::Members;
    let mut state = ListState::default().with_selected(members_focused.then_some(app.member_sel));
    frame.render_stateful_widget(
        highlight(List::new(members).block(pane_block(" Members ", members_focused))),
        members_area,
        &mut state,
    );
}

fn pane_block(title: &str, focused: bool) -> Block<'_> {
    let block = Block::new().borders(Borders::ALL).title(title);
    if focused {
        block.border_style(Style::new().fg(Color::Cyan))
    } else {
        block
    }
}

fn size(bytes: i64) -> String {
    match bytes {
        b if b < 1024 => format!("{b} B"),
        b if b < 1024 * 1024 => format!("{:.1} KB", b as f64 / 1024.0),
        b => format!("{:.1} MB", b as f64 / 1024.0 / 1024.0),
    }
}

fn confirm(what: &Confirm, frame: &mut Frame, area: Rect) {
    let (title, lines) = match what {
        Confirm::DeleteFile(name) => (
            " Delete file ",
            vec![Line::from(format!(
                "Delete '{name}' for every member of the group?"
            ))],
        ),
        Confirm::RemoveMember(m) => (
            " Remove member ",
            vec![
                Line::from(format!("Remove {} from the group?", short(m))),
                Line::from(
                    "They lose access, and a new group key is shared with the others.".dim(),
                ),
            ],
        ),
    };
    let popup = centered(area, 70, 6);
    frame.render_widget(Clear, popup);
    let block = Block::bordered()
        .title(Line::from(title.bold()))
        .title_bottom(keys(&[("y", "Yes"), ("n", "No")]).centered())
        .border_set(border::THICK)
        .border_style(Style::new().fg(Color::Red));
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }).block(block),
        popup,
    );
}

fn input(app: &App, purpose: InputPurpose, frame: &mut Frame, area: Rect) {
    let (title, help) = match purpose {
        InputPurpose::GroupName => (" New group name ", "Up to 64 characters"),
        InputPurpose::MemberCommitment => (
            " New member's commitment ",
            "Paste the number shown on their home screen",
        ),
        InputPurpose::OwnerCommitment => (
            " Owner's commitment ",
            "Ask the owner for it (it's on their home screen) and paste it here",
        ),
        InputPurpose::UploadPath => (
            " Path of the file to upload ",
            "e.g. C:\\Users\\me\\notes.txt or ./notes.txt",
        ),
    };
    let popup = centered(area, 70, 7);
    frame.render_widget(Clear, popup);
    let block = Block::bordered()
        .title(Line::from(title.bold()))
        .title_bottom(keys(&[("Enter", "OK"), ("Esc", "Cancel")]).centered())
        .border_set(border::THICK);
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(help.dim()),
            Line::from(""),
            Line::from(format!("> {}█", app.input)),
        ])
        .wrap(Wrap { trim: false })
        .block(block),
        popup,
    );
}

fn highlight(list: List<'_>) -> List<'_> {
    list.highlight_style(Style::new().add_modifier(Modifier::REVERSED))
        .highlight_symbol("▶ ")
}

fn short(commitment: &str) -> String {
    if commitment.len() <= 20 {
        commitment.to_string()
    } else {
        format!(
            "{}…{}",
            &commitment[..10],
            &commitment[commitment.len() - 8..]
        )
    }
}

fn centered(area: Rect, percent_x: u16, height: u16) -> Rect {
    let width = area.width * percent_x / 100;
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + area.height.saturating_sub(height) / 2,
        width,
        height: height.min(area.height),
    }
}
