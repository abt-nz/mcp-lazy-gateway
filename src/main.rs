use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use mcp_lazy_gateway::audit::{self, FileAudit};
use mcp_lazy_gateway::child::Knobs;
use mcp_lazy_gateway::config;
use mcp_lazy_gateway::gateway::Gateway;
use mcp_lazy_gateway::import::{self, ImportOpts};
use mcp_lazy_gateway::log::{default_state_dir, ProfileLog};
use mcp_lazy_gateway::scrub::Scrubber;
use mcp_lazy_gateway::server::GatewayServer;
use rmcp::{transport::stdio, ServiceExt};

#[derive(Parser, Debug)]
#[command(name = "mcp-lazy-gateway", version, about)]
struct Cli {
    /// Path to servers.json (default: ~/.config/mcp-lazy-gateway/servers.json); for
    /// import-claude the file that is edited
    #[arg(long, value_name = "PATH", global = true)]
    config: Option<PathBuf>,

    /// Profile to activate (required when the config defines profiles)
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,

    /// Directory for the profile log and the audit files (default: ~/.local/state/mcp-lazy-gateway)
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Copy HTTP server registrations of Claude Code into servers.json (empty allow list)
    ImportClaude {
        /// Claude Code's config file (~/.claude.json)
        #[arg(long, value_name = "PATH")]
        claude_config: PathBuf,
        /// The project directory whose registrations are read (also <dir>/.mcp.json)
        #[arg(long, value_name = "DIR")]
        project: PathBuf,
        /// Name of a registration to import (repeat the flag or list several names)
        #[arg(long = "server", value_name = "NAME", required = true, num_args = 1..)]
        servers: Vec<String>,
        /// Replace the url and headers of a server that already exists
        #[arg(long)]
        force: bool,
        /// Mark new servers prod: true with an empty allow list (default: allow every tool)
        #[arg(long)]
        prod: bool,
    },
    /// Verify the hash chain of an audit file; exit 0 if intact, 1 if broken
    AuditVerify {
        /// The audit-*.jsonl file
        file: PathBuf,
    },
}

fn default_config_path() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set; pass --config")?;
    Ok(PathBuf::from(home).join(".config/mcp-lazy-gateway/servers.json"))
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::ImportClaude {
            claude_config,
            project,
            servers,
            force,
            prod,
        }) => {
            let config = match cli.config {
                Some(p) => p,
                None => match default_config_path() {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("mcp-lazy-gateway: import-claude: {e}");
                        return ExitCode::FAILURE;
                    }
                },
            };
            let opts = ImportOpts {
                claude_config,
                project,
                servers,
                config,
                force,
                prod,
            };
            match import::run(&opts) {
                Ok(out) => {
                    print!("{out}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("mcp-lazy-gateway: import-claude: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some(Command::AuditVerify { file }) => match audit::verify_file(&file) {
            Ok(n) => {
                println!("ok: {n} record(s), chain intact");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("mcp-lazy-gateway: audit-verify: {}: {e}", file.display());
                ExitCode::FAILURE
            }
        },
        None => match run(cli).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("mcp-lazy-gateway: {e}");
                ExitCode::FAILURE
            }
        },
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
    // A gateway that cannot write its audit file does not start: calls must be auditable.
    let audit = Arc::new(
        FileAudit::create(
            &state_dir,
            snap.profile.as_deref(),
            &snap.hash,
            scrubber.clone(),
            log.clone(),
        )
        .map_err(|e| {
            format!(
                "cannot create the audit file in {}: {e}",
                state_dir.display()
            )
        })?,
    );
    eprintln!(
        "mcp-lazy-gateway: config ok, {} server(s) visible; audit file {}",
        snap.visible_server_names().len(),
        audit.path().display()
    );
    // Startup touches no network: children connect lazily on first use.
    let gateway = Gateway::new(reloader, log, scrubber, Knobs::default(), audit);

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

    // stdin closed or the server stopped: cancel in-flight calls, give them a moment to
    // send notifications/cancelled and write their `aborted` audit records, then close
    // the children (stdio children are killed on drop as well).
    gateway.shutdown();
    gateway.drain(Duration::from_secs(3)).await;
    sweeper.abort();
    gateway.close_all().await;
    result.map(|_| ())
}
