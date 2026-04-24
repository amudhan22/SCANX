use std::sync::Arc;
use crossterm::{
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::Terminal;
use scanx_core::{
    agents::{scan::ScanAgent, Agent},
    config::{Config, LlmProvider},
    llm::{LlmBackend, claude::ClaudeBackend, ollama::OllamaBackend},
    types::{AgentContext, AgentTask},
};

mod app;
mod events;
mod ui;

use app::{App, AppState};
use events::{poll_event, TuiEvent};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    enable_raw_mode()?;
    let mut stdout = std::io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = ratatui::backend::CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let result = run_app(&mut terminal).await;

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    result
}

async fn run_app(
    terminal: &mut Terminal<ratatui::backend::CrosstermBackend<std::io::Stdout>>,
) -> anyhow::Result<()> {
    let mut app = App::new();
    let config = Config::load_default();

    let llm: Arc<dyn LlmBackend> = match config.llm.provider {
        LlmProvider::Ollama => Arc::new(OllamaBackend::default_local(&config.llm.model)),
        LlmProvider::Claude => {
            let key = config
                .llm
                .api_key
                .clone()
                .or_else(|| std::env::var("ANTHROPIC_API_KEY").ok())
                .ok_or_else(|| anyhow::anyhow!("ANTHROPIC_API_KEY not set"))?;
            Arc::new(ClaudeBackend::new(key, &config.llm.model))
        }
    };

    let scratch_dir = std::env::temp_dir().join("scanx-scratch");
    std::fs::create_dir_all(&scratch_dir)?;
    let ctx = Arc::new(AgentContext {
        scratch_dir,
        config: Arc::new(config),
    });

    loop {
        terminal.draw(|f| ui::render(f, &app))?;

        if let Some(event) = poll_event()? {
            match event {
                TuiEvent::Quit => break,
                TuiEvent::Char(c) if app.state == AppState::Idle => app.input.push(c),
                TuiEvent::Backspace if app.state == AppState::Idle => {
                    app.input.pop();
                }
                TuiEvent::ScrollUp => app.scroll = app.scroll.saturating_sub(1),
                TuiEvent::ScrollDown => app.scroll = app.scroll.saturating_add(1),
                TuiEvent::Enter if app.state == AppState::Idle => {
                    if let Some(path_str) = app.submit_input() {
                        let agent = ScanAgent::new(Arc::clone(&llm));
                        let task = AgentTask::scan(vec![std::path::PathBuf::from(&path_str)]);
                        match agent.run(task, Arc::clone(&ctx)).await {
                            Ok(output) => {
                                if output.findings.is_empty() {
                                    app.push_message("No findings.".to_string(), false);
                                } else {
                                    for f in &output.findings {
                                        app.push_message(
                                            format!(
                                                "[{:?}] {} (line {}): {}",
                                                f.severity, f.title, f.line, f.description
                                            ),
                                            false,
                                        );
                                    }
                                }
                            }
                            Err(e) => app.push_message(format!("Error: {e}"), false),
                        }
                        app.state = AppState::Idle;
                    }
                }
                _ => {}
            }
        }
    }

    Ok(())
}
