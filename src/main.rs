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
use mcp_lazy_gateway::policycli::{self, PolicyOp};
use mcp_lazy_gateway::scrub::Scrubber;
use mcp_lazy_gateway::server::GatewayServer;
use rmcp::{transport::stdio, ServiceExt};
use serde_json::json;

#[derive(Parser, Debug)]
#[command(name = "mcp-lazy-gateway", version, about)]
struct Cli {
    /// Path to servers.json (default: ~/.config/mcp-lazy-gateway/servers.json); for
    /// import-claude and policy the file that is edited
    #[arg(long, value_name = "PATH", global = true)]
    config: Option<PathBuf>,

    /// Profile to activate (default: the profile whose `projects` contain the working
    /// directory, else none: only `common` servers)
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,

    /// Directory for the profile log and the audit files (default: ~/.local/state/mcp-lazy-gateway)
    #[arg(long, value_name = "DIR", global = true)]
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
        /// Store the server under this name (exactly one --server)
        #[arg(long = "as", value_name = "NAME")]
        as_name: Option<String>,
        /// Create or extend this profile: add the servers and the canonical --project path
        #[arg(long, value_name = "NAME")]
        profile: Option<String>,
    },
    /// Show or edit the server-level allow / deny lists (a convenience with an audit
    /// record; enforcement is the gateway's config and Claude Code's permissions)
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Verify the hash chain of an audit file; exit 0 if intact, 1 if broken
    AuditVerify {
        /// The audit-*.jsonl file
        file: PathBuf,
    },
}

#[derive(Subcommand, Debug)]
enum PolicyAction {
    /// Print name, host, PROD, allow and deny of one server or all servers
    Show {
        /// The server (default: all)
        server: Option<String>,
    },
    /// Add globs to the deny list of a server (narrows)
    Deny {
        server: String,
        #[arg(required = true, num_args = 1..)]
        globs: Vec<String>,
    },
    /// Remove globs from the deny list of a server (widens)
    Undeny {
        server: String,
        #[arg(required = true, num_args = 1..)]
        globs: Vec<String>,
    },
    /// Remove the allow and deny lists of a server: every tool is allowed (widens)
    Reset { server: String },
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
            as_name,
            profile,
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
                as_name,
                profile,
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
        Some(Command::Policy { action }) => {
            let config = match cli.config.map_or_else(default_config_path, Ok) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("mcp-lazy-gateway: policy: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let state_dir = match cli.state_dir.map_or_else(default_state_dir, Ok) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("mcp-lazy-gateway: policy: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let op = match action {
                PolicyAction::Show { server } => PolicyOp::Show(server),
                PolicyAction::Deny { server, globs } => PolicyOp::Deny(server, globs),
                PolicyAction::Undeny { server, globs } => PolicyOp::Undeny(server, globs),
                PolicyAction::Reset { server } => PolicyOp::Reset(server),
            };
            match policycli::run(&config, &state_dir, &op) {
                Ok(out) => {
                    print!("{out}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("mcp-lazy-gateway: policy: {e}");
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
    // The profile is selected once, here: --profile, else the working directory.
    let cwd = std::env::current_dir().ok();
    let reloader = config::Reloader::start(path, cli.profile.as_deref(), cwd.as_deref())
        .map_err(|e| e.to_string())?;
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
    let mut genesis = serde_json::Map::new();
    genesis.insert("selected_by".into(), json!(snap.selected_by.as_str()));
    genesis.insert("matched_project".into(), json!(snap.matched_project));
    let audit = Arc::new(
        FileAudit::create_with(
            &state_dir,
            &audit::file_name(),
            snap.profile.as_deref(),
            &snap.hash,
            genesis,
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
        "mcp-lazy-gateway: config ok, profile {} (selected by {}{}), {} server(s) visible; audit file {}",
        snap.profile.as_deref().unwrap_or("(none)"),
        snap.selected_by.as_str(),
        snap.matched_project
            .as_deref()
            .map(|p| format!(" {p}"))
            .unwrap_or_default(),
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
