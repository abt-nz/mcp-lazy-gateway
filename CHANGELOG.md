# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.7.0] - 2027-01-01

### Added

- `mcp_call` takes `background=true`. For a client that declares the tasks extension
  (`io.modelcontextprotocol/tasks`) the gateway answers at once with an MCP task, and the result is read with
  `tasks/get`; `tasks/cancel` stops the call. The label of such a result also names the task id and the tool.
  Other clients get an ordinary call, and the label says that it did not run in the background.
- Limits of background calls: 16 at once, 3 on one server; a result is kept for 1 hour after the end of the
  call, at most 64 results and 32 MiB together. Results are in memory only and are gone when the gateway
  ends.
- The audit records of a background call have the members `background` and `task_id`.
- `mcp_call` with the tool name `resources/wait` and args `{"uri": "<URI>"}` answers at the next update of a
  resource, with the `_meta` of the notification and without the content, for a child that offers resource
  subscriptions. It follows the policy of `resources/read` and takes no place in the child's call queue. The
  limit is 2 hours in the background and `timeout_s` (default 600 s) otherwise; `tool_timeouts` changes both.
  When an update may have been missed (the first wait on a connection, a lost or replaced connection, too many
  updates) the answer says to check the state once and to wait again. A child that neither subscribes the
  caller itself nor tells a late subscriber can end a job between its start and the subscription; then only
  the limit ends the wait.

### Changed

- The resources hint of `mcp_servers` and `mcp_tools` names `resources/wait` for a server with resource
  subscriptions, and otherwise says that the server does not push updates.

### Fixed

- SIGINT, SIGTERM and SIGHUP end the serving gateway the same way as a closed stdin, with exit code 0: calls
  in flight are cancelled on the child and recorded as `aborted` or `not-sent`. Before, the signal killed the
  gateway at once; Claude Code sends SIGINT and SIGTERM when it exits. A shutdown no longer waits for the token
  refresh of a call that was answered 401, and closes the children all at once.

## [0.6.0] - 2027-01-01

### Changed

- The label of an `mcp_call` answer is one line: the server, `[PROD]` for a prod server and the nonce. It
  no longer carries the configured description, and speaks of the arguments only when they were not
  validated. The first line of an error reply no longer carries the description either.
- The shape of `structuredContent` changed: `gateway` holds only `label`, `gateway.meta` is gone. The full
  meta stays in `_meta["mcp-lazy-gateway"]`.
- `mcp_tools` tool rows no longer have `serverDescription`; the description is listed once per server in
  `servers` / `notChecked`. With `names` a row entry holds `server` and the full `tool` object, without the
  shortened `description` copy.
- `mcp_tools` with `server` or `names` reads the tool lists from the children again instead of answering
  from the cache. Without `server`, only connected children are read and no connection is opened.

### Fixed

- A tool list that could not be read again is no longer answered from the old cache.
- `mcp_call` no longer refuses arguments because of an outdated cached schema: it reads the tool list once
  more and validates again before refusing.

## [0.5.0] - 2026-12-29

### Added

- `mcp_call` reads a resource of a child server: the reserved tool name `resources/read` with args
  `{"uri": "..."}`. The URI goes to the child unchanged. The same `allow` / `deny` policy, timeouts and
  audit apply under that name; the audit does not record the URI. One read returns at most 4 MiB of blob
  data; a blob that would pass the limit is replaced by a note with its URI and size.
- `mcp_tools` and `mcp_servers` say how to read resources (`resourcesHint`) for a connected server that
  has them and whose policy allows it. Resource updates are not pushed through the gateway.
- `mcp_tools` for one `server` without `names` returns the child's own instructions, marked as untrusted
  (`childInstructions`).

### Changed

- After the upgrade a server with `allow: ["*"]`, or without an `allow` list, also lets its resources be
  read. `mcp-lazy-gateway policy deny <server> resources/read` closes it. An `allow` list that does not
  match `resources/read` does not open it.
- A child's instructions are cut at 8,000 characters instead of 2,000.
- The MCP Registry description now says what the gateway is for.

## [0.4.2] - 2026-12-22

### Added

- A final release is also published to the official MCP Registry as `io.github.abt-nz/mcp-lazy-gateway`
  (cargo package, `server.json`).

## [0.4.1] - 2026-12-16

### Changed

- Documentation moved to <https://abt.nz/mcp-lazy-gateway/en/docs/>, which is now the full reference: every
  subcommand, every config key, the four tools, OAuth, audit and the threat model, brought in line with the code.
  The README is now short: overview, install, quick start, the Claude Code permission rules (the `allow` rules
  require 0.4.0 or newer) and a short threat model, with links to the site.
- Documented that a command prefixed with environment variables (`XDG_STATE_HOME=... mcp-lazy-gateway ...`) does
  not match a Claude Code `allow` rule and prompts (checked live in default permission mode).

No change to the binary's behaviour.

## [0.4.0] - 2026-12-16

### Security

- `--config` and `--state-dir` were accepted after a subcommand, so `mcp-lazy-gateway policy deny srv x --config
  /other.json` matched a Claude Code allow rule such as `Bash(mcp-lazy-gateway policy deny:*)` and ran without a
  prompt on another file. The flags are now accepted only before the subcommand (see Changed).

### Changed

- **Breaking:** `--config` and `--state-dir` go before the subcommand, for every subcommand:
  `mcp-lazy-gateway --config PATH policy deny srv x`. After a subcommand they are an error. This includes
  `import-claude`: `mcp-lazy-gateway --config PATH import-claude ...` (it used to take `--config` after
  `import-claude`). `--profile` is unchanged, and `import-claude` keeps its own `--profile`.
- **Breaking:** the url of a server with `"auth": "oauth"` must be `https://`, and this is checked when the config
  is loaded. `http://` is refused, also for a loopback IP literal (the test switch
  `MCP_LAZY_GATEWAY_TEST_OAUTH_HTTP_LOOPBACK` still allows loopback http, for tests only). The error is
  `invalid config: server "<name>": with "auth": "oauth" https is required: the url must start with https://`.
- README: the Claude Code `allow` rule prefixes now hold (they cannot be followed by `--config` or `--state-dir`);
  this needs 0.4.0 or newer.

### Fixed

- The `import-claude` help said "(empty allow list)"; new servers get `allow: ["*"]`.
- The `--config` and `--state-dir` help says that the flags go before the subcommand.

## [0.3.0] - 2026-12-14

### Added

- OAuth 2.1 client for http servers (`"auth": "oauth"`, optional `oauth.scopes`, `oauth.client_id`,
  `oauth.redirect_uri`): protected resource and authorization server discovery (RFC 9728, RFC 8414 or OpenID
  Connect), dynamic client registration, PKCE S256, the RFC 8707 `resource` (a different `resource` in the
  metadata is refused), RFC 9207 `iss` checks, an issuer pin, https-only endpoints, single-use pending logins, and
  tokens in 0600 files under `<state dir>/oauth/<server>/` guarded by a `flock`. Secrets are scrubbed and never
  printed.
- The gateway uses the OAuth tokens: the access token is refreshed ahead of its expiry under a lock shared by all
  processes (a running connection picks the new token up without reconnecting), and a 401 at connect refreshes
  the token and reconnects once.
- `mcp_call` (and `mcp_tools` naming one server) on a server that needs a login returns an `auth` error with the
  authorization URL, the `auth host:` line and the `auth complete` command (also in `_meta`), and reuses a pending
  login with 3 minutes or more left. A changed issuer or url, or a failed discovery, gets no URL and points to
  `auth login`.
- `mcp_servers` shows `auth` (`null` or the OAuth state) per server.
- Error class `auth` and the call outcome `auth-rejected`. Login-required replies, failed refreshes and 401/403
  answers never count toward the circuit breaker.
- `auth status|login|complete|logout`: log in from the command line or from chat (open the printed URL, paste the
  address the browser ends on into `auth complete`). `auth login` prints the authorization host on its own line.
- `server add NAME --url URL [--auth oauth] [--scope S]... [--client-id ID] [--description T] [--prod]`: add an http
  server to servers.json (takes and prints no secrets, no `allow` list).
- Audit record kinds `login-start`, `login-complete`, `refresh-failure`, `logout` and `server-add`.
- OAuth hardening: the default redirect is `http://localhost:47613/callback/<server>`, so a code for another
  server's login is refused before any request; `auth login` and login-required replies also print `issuer host:`
  and `token host:` lines and a `WARNING` when the authorization and token endpoints are on different hosts; URLs
  named by a server must be plain ASCII and endpoints are stored as parsed URLs; tokens and client secrets shorter
  than 16 characters are refused; text of an authorization server is shown as `the authorization server said:
  "..."` in printable ASCII; more internal IP literals are refused (CGNAT-like, benchmarking, reserved, multicast,
  site-local, 6to4, local-use NAT64); the `auth complete` hint reads the address from stdin through a quoted
  heredoc.
- A token refresh runs on its own task, so a call that times out or is cancelled does not lose a rotated refresh
  token; a 401 on `tools/list` is an `auth` error that refreshes the token and lets the next call reconnect; a
  listing without `server` reads the stored files only; a pending login is reused only when the scopes, the static
  `client_id` and the `redirect_uri` still match the configuration.

### Changed

- A 401 in the middle of a call on an OAuth server refreshes the token and reconnects on the next call, but the
  call itself is never resent: it is reported as an `auth` error and audited as `auth-rejected`.
- README: the suggested Claude Code `allow` rules no longer include the `Bash(mcp-lazy-gateway * <subcommand> *)`
  form, which Claude Code warns allows any option (`--state-dir`, `--config`); the `ask` rules keep both forms.

## [0.2.0] - 2026-12-12

### Added

- `profile show|create|add-project|remove-project|add-server|remove-server|delete` and `common add|remove`:
  manage profiles and the `common` list without reading servers.json. Same mechanics as `policy` (flock,
  loader validation, atomic 0600 write, before/after without secrets) and a hash-linked `profile-edit` audit
  record. Project directories are stored canonicalized; a directory bound to another profile is refused;
  `delete` of a non-empty profile needs `--force`. Running sessions keep their profile until restarted.
- `profile` / `common` edits that flip the no-profiles-no-common fallback (unmatched sessions see every server vs
  only `common`) print a `WARNING:` line with the server names (on narrowing: the servers
  unmatched sessions lose and the `common` ones they still see) and mark the `profile-edit` audit record with
  `fallback: widened|narrowed`; the edit itself is applied as before.

### Changed

- Publishing to crates.io now uses Trusted Publishing (OIDC) instead of a stored token.

### Removed

- Unused `anyhow` dependency.

## [0.1.0] - 2026-12-11

First release.

### Added

- Four tools with static descriptions, however many children sit behind the gateway: `mcp_servers`,
  `mcp_tools`, `mcp_call` and `mcp_log`. Children are connected lazily, on first use, and only the tools the
  model asks for are described to it.
- Profiles. The profile is chosen once, when the gateway starts: by `--profile NAME`, otherwise by the longest
  `projects` entry that contains the working directory (compared component-wise), otherwise no profile. A
  `common` list of servers is visible in every profile, including when none is selected.
- Policy: per-server `allow` and `deny` lists with `*` and `?` globs, deny beats allow, and profile `overrides`
  that can narrow but never widen. A missing `allow` allows every tool.
- The `policy` command (`show`, `deny`, `undeny`, `reset`): edits `deny` and `allow` of a server under a file
  lock and writes a `policy-edit` audit record.
- Hot reload: the config is re-checked on every tool call and applied without restarting the client. An invalid
  file is rejected and the old config stays in force.
- `import-claude`: copies HTTP MCP servers from a Claude Code config into the gateway config, optionally
  creating or extending a profile.
- Hash-linked audit log written to the state directory, and `audit-verify` to check a file's chain.
- Call rules: a sent call is never sent again (no replay), `timeout_s` and cancellation handling, and an
  explicit "outcome unknown" error when a sent call may have executed.
- Secret scrubbing of text the gateway writes itself (errors, `mcp_servers`, `mcp_tools` gateway fields,
  `mcp_log`, the audit file, the profile log and `import-claude` output). Child results and `mcp_call`
  arguments are not changed.
- Release targets: Linux x86_64 and aarch64 (static musl binaries) and macOS aarch64, attached to the GitHub
  release with SHA-256 sums, plus publication to crates.io.

### Upgrading from 0.1.0-rc builds

- A server marked `prod` with no `allow` list is now allow-all (in early release candidates it was deny-all).
  `prod` is a label only and does not change the policy. Add `deny` globs or an explicit `allow` list to such
  servers before upgrading.
- Newer config fields (`common`, `projects`) are rejected by older binaries, because unknown keys are a load
  error. After upgrading the binary, restart every Claude Code session so that no old gateway process keeps
  reading the new file.
- When a child returns `structuredContent`, `mcp_call` wraps it as
  `{"gateway": {"label": ..., "meta": ...}, "result": <the child's structuredContent, unmodified>}`.
