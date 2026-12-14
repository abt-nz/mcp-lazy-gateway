# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- OAuth 2.1 client for http servers (`"auth": "oauth"`, optional `oauth.scopes`, `oauth.client_id`,
  `oauth.redirect_uri`): protected resource and authorization server discovery (RFC 9728, RFC 8414 or OpenID
  Connect), dynamic client registration, PKCE S256, the RFC 8707 `resource` (a different `resource` in the
  metadata is refused), RFC 9207 `iss` checks, an issuer pin, https-only endpoints, single-use pending logins, and
  tokens in 0600 files under `<state dir>/oauth/<server>/` guarded by a `flock`. Secrets are scrubbed and never
  printed. The gateway does not use the tokens yet: a call to an OAuth server returns a gateway error.
- `auth status|login|complete|logout`: log in from the command line or from chat (open the printed URL, paste the
  address the browser ends on into `auth complete`). `auth login` prints the authorization host on its own line.
- `server add NAME --url URL [--auth oauth] [--scope S]... [--client-id ID] [--description T] [--prod]`: add an http
  server to servers.json (takes and prints no secrets, no `allow` list).
- Audit record kinds `login-start`, `login-complete`, `refresh-failure`, `logout` and `server-add`.

### Changed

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
