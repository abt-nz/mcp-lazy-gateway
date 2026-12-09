use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use mcp_lazy_gateway::config;
use rmcp::{transport::stdio, ServerHandler, ServiceExt};

#[derive(Parser, Debug)]
#[command(name = "mcp-lazy-gateway", version, about)]
struct Cli {
    /// Path to servers.json (default: ~/.config/mcp-lazy-gateway/servers.json)
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Profile to activate (required when the config defines profiles)
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Copy HTTP server registrations from Claude Code config (not implemented yet)
    ImportClaude {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Verify an audit log file (not implemented yet)
    AuditVerify {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

/// Stub MCP server: no tools yet.
#[derive(Debug, Clone)]
struct Stub;

impl ServerHandler for Stub {}

fn default_config_path() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set; pass --config")?;
    Ok(PathBuf::from(home).join(".config/mcp-lazy-gateway/servers.json"))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(cmd) = &cli.command {
        let name = match cmd {
            Command::ImportClaude { .. } => "import-claude",
            Command::AuditVerify { .. } => "audit-verify",
        };
        println!("{name}: not implemented yet");
        return ExitCode::SUCCESS;
    }
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("mcp-lazy-gateway: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    let path = match cli.config {
        Some(p) => p,
        None => default_config_path()?,
    };
    let reloader = config::Reloader::new(path, cli.profile).map_err(|e| e.to_string())?;
    let snap = reloader.snapshot();
    eprintln!(
        "mcp-lazy-gateway: config ok, {} server(s) visible",
        snap.visible_server_names().len()
    );
    let running = Stub
        .serve(stdio())
        .await
        .map_err(|e| format!("MCP initialization failed: {e:?}"))?;
    running
        .waiting()
        .await
        .map_err(|e| format!("MCP server error: {e:?}"))?;
    Ok(())
}
