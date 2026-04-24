use ratatui::{
    layout::{Constraint, Direction, Layout},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, List, ListItem, Paragraph},
    Frame,
};
use crate::app::App;

pub fn render(frame: &mut Frame, app: &App) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Min(3),
            Constraint::Length(3),
            Constraint::Length(1),
        ])
        .split(frame.area());

    let items: Vec<ListItem> = app
        .messages
        .iter()
        .map(|(text, is_user)| {
            let style = if *is_user {
                Style::default().fg(Color::Cyan)
            } else {
                Style::default().fg(Color::White)
            };
            ListItem::new(Line::from(Span::styled(text.clone(), style)))
        })
        .collect();

    let messages = List::new(items)
        .block(Block::default().borders(Borders::ALL).title("scanx"))
        .highlight_style(Style::default().add_modifier(Modifier::BOLD));

    frame.render_widget(messages, chunks[0]);

    let state_label = match app.state {
        crate::app::AppState::Idle => "idle",
        crate::app::AppState::Scanning => "scanning...",
        crate::app::AppState::Done => "done",
    };
    let input = Paragraph::new(app.input.as_str()).block(
        Block::default()
            .borders(Borders::ALL)
            .title(format!("Enter path [{state_label}]")),
    );
    frame.render_widget(input, chunks[1]);

    let status = Paragraph::new("q: quit | Enter: scan | ↑↓: scroll");
    frame.render_widget(status, chunks[2]);
}
