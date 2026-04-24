use clap::Args;
use scanx_core::{
    agents::{scan::ScanAgent, Agent},
    config::{Config, LlmProvider},
    llm::{claude::ClaudeBackend, ollama::OllamaBackend, LlmBackend},
    types::{AgentContext, AgentTask},
};
use std::{path::PathBuf, sync::Arc};

#[derive(Args, Debug)]
pub struct ScanArgs {
    /// Paths to scan (files or directories)
    pub paths: Vec<PathBuf>,

    /// Output format (text|json|sarif)
    #[arg(long, default_value = "text")]
    pub format: String,
}

pub async fn run_scan(args: ScanArgs) -> anyhow::Result<()> {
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

    let scratch_tmp = tempfile::Builder::new().prefix("scanx-").tempdir()?;
    let scratch_dir = scratch_tmp.path().to_owned();

    let ctx = Arc::new(AgentContext {
        scratch_dir,
        config: Arc::new(config),
    });

    let agent = ScanAgent::new(llm);
    let task = AgentTask::scan(args.paths);
    let output = agent.run(task, ctx).await?;

    match args.format.as_str() {
        "json" => {
            println!("{}", serde_json::to_string_pretty(&output.findings)?);
        }
        "text" => {
            println!("{}", output.summary);
            for f in &output.findings {
                println!(
                    "[{:?}] {} — {}:{} — {}",
                    f.severity,
                    f.title,
                    f.file.display(),
                    f.line,
                    f.description
                );
            }
        }
        other => anyhow::bail!("unknown output format {:?}; supported: text, json", other),
    }

    Ok(())
}
