use std::future::Future;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use mcp_lazy_gateway::audit::{self, FileAudit};
use mcp_lazy_gateway::authcli::{self, AuthOp, ServerAddArgs};
use mcp_lazy_gateway::child::Knobs;
use mcp_lazy_gateway::config::{self, LoadOptions};
use mcp_lazy_gateway::gateway::Gateway;
use mcp_lazy_gateway::import::{self, ImportOpts};
use mcp_lazy_gateway::log::{default_state_dir, ProfileLog};
use mcp_lazy_gateway::oauth::OAuthEnv;
use mcp_lazy_gateway::policycli::{self, PolicyOp};
use mcp_lazy_gateway::profilecli::{self, ProfileOp};
use mcp_lazy_gateway::scrub::Scrubber;
use mcp_lazy_gateway::server::GatewayServer;
use rmcp::{transport::stdio, ServiceExt};
use serde_json::json;
use tokio::signal::unix::{signal, SignalKind};

#[derive(Parser, Debug)]
#[command(name = "mcp-lazy-gateway", version, about)]
struct Cli {
    /// Path to servers.json (default: ~/.config/mcp-lazy-gateway/servers.json); for
    /// import-claude, policy, profile, common, auth and server the file that is read or
    /// edited. Goes before the subcommand (`mcp-lazy-gateway --config PATH policy ...`);
    /// after it the flag is an error
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Profile to activate (default: the profile whose `projects` contain the working
    /// directory, else none: only `common` servers)
    #[arg(long, value_name = "NAME")]
    profile: Option<String>,

    /// Directory for the profile log and the audit files (default: ~/.local/state/mcp-lazy-gateway).
    /// Goes before the subcommand, like --config
    #[arg(long, value_name = "DIR")]
    state_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Copy HTTP server registrations of Claude Code into servers.json (new servers allow every tool)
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
    /// Show or edit the profiles (projects and servers) with an audit record; running
    /// gateways keep their profile until restarted
    Profile {
        #[command(subcommand)]
        action: ProfileAction,
    },
    /// Edit the top-level `common` server list (visible in every profile) with an audit
    /// record
    Common {
        #[command(subcommand)]
        action: CommonAction,
    },
    /// Log in to servers with `"auth": "oauth"`: show the state, start and complete a
    /// login, or forget the local tokens
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Add a server to servers.json (takes and prints no secrets)
    Server {
        #[command(subcommand)]
        action: ServerAction,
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

#[derive(Subcommand, Debug)]
enum ProfileAction {
    /// Print the projects and servers of one profile, or of all profiles and `common`
    Show {
        /// The profile (default: all)
        name: Option<String>,
    },
    /// Create an empty profile
    Create { name: String },
    /// Bind a project directory (stored canonicalized) to a profile
    AddProject { name: String, dir: PathBuf },
    /// Unbind a project directory from a profile
    RemoveProject { name: String, dir: PathBuf },
    /// Add servers to a profile (widens)
    AddServer {
        name: String,
        #[arg(required = true, num_args = 1..)]
        servers: Vec<String>,
    },
    /// Remove servers from a profile
    RemoveServer {
        name: String,
        #[arg(required = true, num_args = 1..)]
        servers: Vec<String>,
    },
    /// Delete an empty profile; --force deletes one with projects, servers or overrides
    Delete {
        name: String,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand, Debug)]
enum CommonAction {
    /// Add servers to `common` (widens every profile)
    Add {
        #[arg(required = true, num_args = 1..)]
        servers: Vec<String>,
    },
    /// Remove servers from `common`
    Remove {
        #[arg(required = true, num_args = 1..)]
        servers: Vec<String>,
    },
}

#[derive(Subcommand, Debug)]
enum AuthAction {
    /// Print the login state of one OAuth server or of all of them (no network)
    Status {
        /// The server (default: all with "auth": "oauth")
        server: Option<String>,
    },
    /// Start a login: print the authorization URL to open in a browser
    Login { server: String },
    /// Finish a login with the address the browser ended on
    Complete {
        /// The full address from the browser's address bar; `-` reads one line from stdin
        url: String,
    },
    /// Delete the local tokens and the pending login (the server is not contacted)
    Logout {
        server: String,
        /// Also delete the client registration and the issuer pin
        #[arg(long)]
        forget_client: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ServerAction {
    /// Add an http server (every tool allowed; edit servers.json to restrict)
    Add {
        name: String,
        /// The MCP endpoint (no userinfo, no query)
        #[arg(long, value_name = "URL")]
        url: String,
        /// Authenticate with OAuth (log in afterwards with `auth login`)
        #[arg(long, value_parser = ["oauth"])]
        auth: Option<String>,
        /// A scope to request (repeat the flag); needs --auth
        #[arg(long = "scope", value_name = "SCOPE", requires = "auth")]
        scopes: Vec<String>,
        /// A client id registered by hand (instead of dynamic registration); needs --auth
        #[arg(long, value_name = "ID", requires = "auth")]
        client_id: Option<String>,
        #[arg(long, value_name = "TEXT")]
        description: Option<String>,
        /// Mark the server as production
        #[arg(long)]
        prod: bool,
    },
}

/// The test switch that lets the OAuth client use http for loopback IP literals.
const TEST_HTTP_LOOPBACK: &str = "MCP_LAZY_GATEWAY_TEST_OAUTH_HTTP_LOOPBACK";

fn insecure_loopback() -> bool {
    std::env::var_os(TEST_HTTP_LOOPBACK).is_some_and(|v| v == "1")
}

/// The config loader's options: the same test switch, handed over explicitly (the loader
/// itself never reads the environment).
fn load_options() -> LoadOptions {
    LoadOptions {
        allow_loopback_http: insecure_loopback(),
    }
}

/// Run an `auth` command and print its result.
async fn run_auth(config: Option<PathBuf>, state_dir: Option<PathBuf>, op: AuthOp) -> ExitCode {
    let hint_flags = authcli::hint_flags(config.as_deref(), state_dir.as_deref());
    let paths = || -> Result<(PathBuf, PathBuf), String> {
        let config = config.map_or_else(default_config_path, Ok)?;
        let state_dir = state_dir.map_or_else(default_state_dir, Ok)?;
        Ok((config, state_dir))
    };
    let (config, state_dir) = match paths() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("mcp-lazy-gateway: auth: {e}");
            return ExitCode::FAILURE;
        }
    };
    let insecure = insecure_loopback();
    if insecure {
        eprintln!(
            "mcp-lazy-gateway: auth: {TEST_HTTP_LOOPBACK} is set; http to loopback IPs is \
             accepted (tests only)"
        );
    }
    let env = OAuthEnv {
        insecure_loopback: insecure,
        hint_flags,
        ..OAuthEnv::default()
    };
    match authcli::run(&config, &state_dir, env, &op).await {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("mcp-lazy-gateway: auth: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Run `server add` and print its result.
fn run_server_add(
    config: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    args: ServerAddArgs,
) -> ExitCode {
    let paths = || -> Result<(PathBuf, PathBuf), String> {
        let config = config.map_or_else(default_config_path, Ok)?;
        let state_dir = state_dir.map_or_else(default_state_dir, Ok)?;
        Ok((config, state_dir))
    };
    let (config, state_dir) = match paths() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("mcp-lazy-gateway: server: {e}");
            return ExitCode::FAILURE;
        }
    };
    match authcli::server_add(&config, &state_dir, &args, load_options()) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("mcp-lazy-gateway: server: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Run a `profile` / `common` command and print its result.
fn run_profile(
    cmd: &str,
    config: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    op: ProfileOp,
) -> ExitCode {
    let paths = || -> Result<(PathBuf, PathBuf), String> {
        let config = config.map_or_else(default_config_path, Ok)?;
        let state_dir = state_dir.map_or_else(default_state_dir, Ok)?;
        Ok((config, state_dir))
    };
    let (config, state_dir) = match paths() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("mcp-lazy-gateway: {cmd}: {e}");
            return ExitCode::FAILURE;
        }
    };
    match profilecli::run(&config, &state_dir, &op, load_options()) {
        Ok(out) => {
            print!("{out}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("mcp-lazy-gateway: {cmd}: {e}");
            ExitCode::FAILURE
        }
    }
}

fn default_config_path() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME").ok_or("HOME is not set; pass --config")?;
    Ok(PathBuf::from(home).join(".config/mcp-lazy-gateway/servers.json"))
}

fn main() -> ExitCode {
    let runtime = tokio::runtime::Runtime::new().expect("cannot start the tokio runtime");
    let code = runtime.block_on(dispatch());
    // Not a plain drop: after a signal the read of stdin still blocks a thread, and a drop
    // would wait for it. The tasks are dropped here too, which kills any child left.
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_WAIT);
    code
}

async fn dispatch() -> ExitCode {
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
                load: load_options(),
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
            match policycli::run(&config, &state_dir, &op, load_options()) {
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
        Some(Command::Profile { action }) => {
            let op = match action {
                ProfileAction::Show { name } => ProfileOp::Show(name),
                ProfileAction::Create { name } => ProfileOp::Create(name),
                ProfileAction::AddProject { name, dir } => ProfileOp::AddProject(name, dir),
                ProfileAction::RemoveProject { name, dir } => ProfileOp::RemoveProject(name, dir),
                ProfileAction::AddServer { name, servers } => ProfileOp::AddServer(name, servers),
                ProfileAction::RemoveServer { name, servers } => {
                    ProfileOp::RemoveServer(name, servers)
                }
                ProfileAction::Delete { name, force } => ProfileOp::Delete { name, force },
            };
            run_profile("profile", cli.config, cli.state_dir, op)
        }
        Some(Command::Common { action }) => {
            let op = match action {
                CommonAction::Add { servers } => ProfileOp::CommonAdd(servers),
                CommonAction::Remove { servers } => ProfileOp::CommonRemove(servers),
            };
            run_profile("common", cli.config, cli.state_dir, op)
        }
        Some(Command::Auth { action }) => {
            let op = match action {
                AuthAction::Status { server } => AuthOp::Status(server),
                AuthAction::Login { server } => AuthOp::Login(server),
                AuthAction::Complete { url } => AuthOp::Complete(url),
                AuthAction::Logout {
                    server,
                    forget_client,
                } => AuthOp::Logout {
                    server,
                    forget_client,
                },
            };
            run_auth(cli.config, cli.state_dir, op).await
        }
        Some(Command::Server { action }) => {
            let ServerAction::Add {
                name,
                url,
                auth,
                scopes,
                client_id,
                description,
                prod,
            } = action;
            let args = ServerAddArgs {
                name,
                url,
                oauth: auth.is_some(),
                scopes,
                client_id,
                description,
                prod,
            };
            run_server_add(cli.config, cli.state_dir, args)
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

/// How long the closing of the children may take after a signal.
const SIGNAL_CLOSE_LIMIT: Duration = Duration::from_secs(4);
/// How long the end of the process waits for the threads of the runtime.
const RUNTIME_SHUTDOWN_WAIT: Duration = Duration::from_millis(250);

/// Resolves at the first SIGINT, SIGTERM or SIGHUP. The call installs the handlers and they
/// are never removed, so a later signal does not kill the process.
fn stop_signal() -> std::io::Result<impl Future<Output = ()>> {
    let mut int = signal(SignalKind::interrupt())?;
    let mut term = signal(SignalKind::terminate())?;
    let mut hup = signal(SignalKind::hangup())?;
    Ok(async move {
        tokio::select! {
            _ = int.recv() => {}
            _ = term.recv() => {}
            _ = hup.recv() => {}
        }
    })
}

async fn run(cli: Cli) -> Result<(), String> {
    let hint_flags = authcli::hint_flags(cli.config.as_deref(), cli.state_dir.as_deref());
    let path = match cli.config {
        Some(p) => p,
        None => default_config_path()?,
    };
    // The profile is selected once, here: --profile, else the working directory.
    let cwd = std::env::current_dir().ok();
    let reloader =
        config::Reloader::start_with(path, cli.profile.as_deref(), cwd.as_deref(), load_options())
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
    // From here on these signals start the orderly shutdown below.
    let signalled = stop_signal().map_err(|e| format!("cannot handle signals: {e}"))?;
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
    // OAuth servers keep their files in the state dir; the hint flags make the commands the
    // gateway prints work for this gateway's paths.
    let insecure = insecure_loopback();
    if insecure {
        log.write(
            "warn",
            None,
            &format!(
                "{TEST_HTTP_LOOPBACK} is set; http to loopback IPs is accepted for OAuth \
                 servers (tests only)"
            ),
        );
    }
    let knobs = Knobs {
        oauth: OAuthEnv {
            state_dir: Some(state_dir.clone()),
            insecure_loopback: insecure,
            hint_flags,
            ..OAuthEnv::default()
        },
        ..Knobs::default()
    };
    // Startup touches no network: children connect lazily on first use.
    let gateway = Gateway::new(reloader, log, scrubber, knobs, audit);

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

    // Pinned, not moved into the select: a dropped server cancels the requests in flight,
    // and their calls would end `cancelled` instead of `aborted`.
    let serving = async {
        let running = GatewayServer::new(gateway.clone())
            .serve(stdio())
            .await
            .map_err(|e| format!("MCP initialization failed: {e:?}"))?;
        running
            .waiting()
            .await
            .map_err(|e| format!("MCP server error: {e:?}"))?;
        Ok::<(), String>(())
    };
    tokio::pin!(serving, signalled);
    let (result, by_signal) = tokio::select! {
        r = &mut serving => (r, false),
        _ = &mut signalled => (Ok(()), true),
    };

    // stdin closed, the server stopped or a signal: cancel in-flight calls, give them a
    // moment to send notifications/cancelled and write their `aborted` audit records, then
    // close the children (stdio children are killed on drop as well). On a signal the
    // server is not waited for: its own drain would delay the cancel.
    gateway.shutdown();
    gateway.drain(Duration::from_secs(3)).await;
    sweeper.abort();
    // A child that does not exit must not hold up the process after a signal, also one that
    // arrives once the shutdown has begun. Without a signal the close is not limited.
    let close = gateway.close_all();
    tokio::pin!(close);
    let closed = !by_signal
        && tokio::select! {
            _ = &mut close => true,
            _ = &mut signalled => false,
        };
    if !closed {
        let _ = tokio::time::timeout(SIGNAL_CLOSE_LIMIT, close).await;
    }
    result
}
