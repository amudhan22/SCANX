use clap::{Parser, Subcommand};
use commands::scan::ScanArgs;

mod commands;

#[derive(Parser)]
#[command(name = "scanx", about = "Security scanner CLI", version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan files or directories for security vulnerabilities
    Scan(ScanArgs),
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan(args) => commands::scan::run_scan(args).await,
    }
}
