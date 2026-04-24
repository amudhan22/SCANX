#[derive(Debug, PartialEq)]
pub enum AppState {
    Idle,
    Scanning,
    Done,
}

pub struct App {
    pub state: AppState,
    pub messages: Vec<(String, bool)>, // (text, is_user)
    pub input: String,
    pub running: bool,
    pub scroll: u16,
}

impl App {
    pub fn new() -> Self {
        Self {
            state: AppState::Idle,
            messages: vec![(
                "scanx ready. Enter a file path to scan.".to_string(),
                false,
            )],
            input: String::new(),
            running: true,
            scroll: 0,
        }
    }

    pub fn push_message(&mut self, text: String, is_user: bool) {
        self.messages.push((text, is_user));
        self.scroll = self.messages.len().saturating_sub(1) as u16;
    }

    pub fn submit_input(&mut self) -> Option<String> {
        let input = self.input.trim().to_string();
        if input.is_empty() {
            return None;
        }
        self.push_message(format!("> {input}"), true);
        self.input.clear();
        self.state = AppState::Scanning;
        Some(input)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_submit_clears_input_and_returns_text() {
        let mut app = App::new();
        app.input = "src/main.rs".to_string();
        let result = app.submit_input();
        assert_eq!(result, Some("src/main.rs".to_string()));
        assert!(app.input.is_empty());
        assert_eq!(app.state, AppState::Scanning);
    }

    #[test]
    fn app_submit_empty_returns_none() {
        let mut app = App::new();
        app.input = "   ".to_string();
        assert_eq!(app.submit_input(), None);
    }
}
