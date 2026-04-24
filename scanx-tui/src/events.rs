use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use std::time::Duration;

#[derive(Debug)]
pub enum TuiEvent {
    Char(char),
    Enter,
    Backspace,
    Quit,
    ScrollUp,
    ScrollDown,
    Tick,
}

pub fn poll_event() -> anyhow::Result<Option<TuiEvent>> {
    if event::poll(Duration::from_millis(50))? {
        if let Event::Key(key) = event::read()? {
            let ev = match key.code {
                KeyCode::Char('q') if key.modifiers.is_empty() => TuiEvent::Quit,
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    TuiEvent::Quit
                }
                KeyCode::Enter => TuiEvent::Enter,
                KeyCode::Backspace => TuiEvent::Backspace,
                KeyCode::Up => TuiEvent::ScrollUp,
                KeyCode::Down => TuiEvent::ScrollDown,
                KeyCode::Char(c) => TuiEvent::Char(c),
                _ => TuiEvent::Tick,
            };
            return Ok(Some(ev));
        }
    }
    Ok(Some(TuiEvent::Tick))
}
