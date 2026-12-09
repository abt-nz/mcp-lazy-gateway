use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use mcp_lazy_gateway::audit::NoopAudit;
use mcp_lazy_gateway::child::Knobs;
use mcp_lazy_gateway::config;
use mcp_lazy_gateway::gateway::Gateway;
use mcp_lazy_gateway::log::{default_state_dir, ProfileLog};
use mcp_lazy_gateway::scrub::Scrubber;
use mcp_lazy_gateway::server::GatewayServer;
use rmcp::{transport::stdio, ServiceExt};

#[derive(Parser, Debug)]
#[command(name = "mcp-lazy-gateway", version, about)]
struct Cli {
    /// Path to servers.json (default: ~/.config/mcp-lazy-gateway/servers.json)
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Profile to activate (required when the config defines profiles)
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,

    /// Directory for the profile log (default: ~/.local/state/mcp-lazy-gateway)
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,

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
        eprintln!("mcp-lazy-gateway: {name}: not implemented yet");
        return ExitCode::FAILURE;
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
    let reloader = config::Reloader::new(path, cli.profile.clone()).map_err(|e| e.to_string())?;
    let snap = reloader.snapshot();
    let scrubber = Arc::new(Scrubber::new());
    let state_dir = match cli.state_dir {
        Some(d) => d,
        None => default_state_dir()?,
    };
    let log = Arc::new(
        ProfileLog::open(&state_dir, snap.profile.as_deref(), scrubber.clone()).map_err(|e| {
            format!(
                "cannot open the profile log in {}: {e}",
                state_dir.display()
            )
        })?,
    );
    eprintln!(
        "mcp-lazy-gateway: config ok, {} server(s) visible",
        snap.visible_server_names().len()
    );
    // Startup touches no network: children connect lazily on first use.
    let gateway = Gateway::new(
        reloader,
        log,
        scrubber,
        Knobs::default(),
        Arc::new(NoopAudit),
    );

    let sweeper = {
        let gw = gateway.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(30));
            loop {
                tick.tick().await;
                gw.idle_sweep().await;
            }
        })
    };

    let running = GatewayServer::new(gateway.clone())
        .serve(stdio())
        .await
        .map_err(|e| format!("MCP initialization failed: {e:?}"))?;
    let result = running
        .waiting()
        .await
        .map_err(|e| format!("MCP server error: {e:?}"));

    // stdin closed or the server stopped: cancel in-flight calls, then close the children.
    gateway.shutdown();
    sweeper.abort();
    gateway.close_all().await;
    result.map(|_| ())
}
