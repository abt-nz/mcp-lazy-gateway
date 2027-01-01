# mcp-lazy-gateway

[![abt-nz/mcp-lazy-gateway MCP server](https://glama.ai/mcp/servers/abt-nz/mcp-lazy-gateway/badges/score.svg)](https://glama.ai/mcp/servers/abt-nz/mcp-lazy-gateway)

A stdio MCP server that sits between an MCP client (built and tested for Claude Code) and any number of
child MCP servers. The client sees exactly **four tools with static descriptions**, however many children
and tools you have behind them. Children are connected **lazily**, on first use, and only the tools you ask
for are described to the model. Every call goes through a per-tool allow/deny policy, a secret scrubber and a
hash-linked audit log.

Why: registering ten MCP servers directly puts hundreds of tool schemas into every conversation, whether
or not they are used. With the gateway the context footprint is constant (four short tool definitions), the
model asks for tool lists and schemas when it needs them, and you decide per tool what it may run.

A long call need not stop the agent. With `background=true`, `mcp_call` runs it as an MCP task. This frees only a
main interactive conversation: a subagent waits for the result, and `claude -p` gets the ordinary form. Results are
kept in memory for one hour and are gone when the gateway ends. The tool name `resources/wait` answers at the next
update of a child's resource, so the agent need not poll. See
[the four tools](https://abt.nz/mcp-lazy-gateway/en/docs/tools/) for the limits and for the cases where an update
can be missed.

Status: version 0.7. Linux and macOS only (Windows is not supported). MIT licensed.

**Documentation: <https://abt.nz/mcp-lazy-gateway/en/docs/>** (the full reference; this README is the short
version). Project page: <https://abt.nz/mcp-lazy-gateway/en/>.

## Install

Pick one.

- **GitHub Releases**: download the archive for your platform from
  <https://github.com/abt-nz/mcp-lazy-gateway/releases>, check it against `SHA256SUMS`, unpack and put
  `mcp-lazy-gateway` on your `PATH`. Targets: `linux-x86_64` and `linux-aarch64` (static musl binaries) and
  `macos-aarch64`.
- **crates.io**: `cargo install mcp-lazy-gateway --locked`
- **From source** (Rust 1.88 or newer):
  `cargo install --git https://github.com/abt-nz/mcp-lazy-gateway --locked`

The build uses rustls, there is no OpenSSL; HTTPS certificates are checked against the system trust store.

MCP Registry name: `mcp-name: io.github.abt-nz/mcp-lazy-gateway`

## Quick start

1. Write `~/.config/mcp-lazy-gateway/servers.json` with mode 0600 (the gateway refuses any other mode or owner):

   ```json
   {
     "servers": {
       "local-tools": {
         "transport": "stdio",
         "command": "example-mcp-server",
         "args": ["--stdio"],
         "description": "Example local stdio server",
         "deny": ["delete_*"]
       },
       "docs": {
         "transport": "http",
         "url": "https://mcp.example.com/mcp",
         "headers": { "Authorization": "Bearer REPLACE_ME" },
         "description": "Example documentation server",
         "allow": ["search_*", "get_page"]
       }
     }
   }
   ```

   A missing `allow` allows every tool, `allow: []` allows nothing, `deny` beats `allow`. Unknown keys are
   errors. A larger annotated example with profiles is `examples/servers.example.json`.
   Existing Claude Code servers can be imported with `mcp-lazy-gateway import-claude`.

2. Register the gateway once, at user scope:

   ```
   claude mcp add --scope user mcp-lazy-gateway -- mcp-lazy-gateway
   ```

   Each project directory gets the profile whose `projects` contain it; `--profile NAME` forces one.

3. Restart Claude Code. The model sees `mcp_servers`, `mcp_tools`, `mcp_call` and `mcp_log`. A call is allowed
   only if the policy allows it, and a call that was sent is never sent again (on a timeout the outcome is
   unknown).

4. Raise Claude Code's own tool timer above the gateway's default call limit of 600 s, in
   `~/.claude/settings.json`:

   ```json
   { "env": { "MCP_TOOL_TIMEOUT": "700000" } }
   ```

Next: [configuration](https://abt.nz/mcp-lazy-gateway/en/docs/configuration/),
[profiles](https://abt.nz/mcp-lazy-gateway/en/docs/profiles/),
[policy](https://abt.nz/mcp-lazy-gateway/en/docs/policy/),
[OAuth servers](https://abt.nz/mcp-lazy-gateway/en/docs/oauth/),
[command line](https://abt.nz/mcp-lazy-gateway/en/docs/cli/),
[the four tools](https://abt.nz/mcp-lazy-gateway/en/docs/tools/),
[audit and logs](https://abt.nz/mcp-lazy-gateway/en/docs/audit-and-logs/).

## Claude Code permission rules

The gateway enforces whatever `servers.json` says and re-reads it on every call, so a model that can edit it can
grant itself tools. What stops that is Claude Code's permission settings. A suggested `~/.claude/settings.json`
(the `allow` rules **require mcp-lazy-gateway 0.4.0 or newer**):

```json
{
  "permissions": {
    "allow": [
      "Bash(mcp-lazy-gateway policy show:*)",
      "Bash(mcp-lazy-gateway policy deny:*)",
      "Bash(mcp-lazy-gateway profile show:*)",
      "Bash(mcp-lazy-gateway profile create:*)",
      "Bash(mcp-lazy-gateway profile add-project:*)",
      "Bash(mcp-lazy-gateway profile add-server:*)",
      "Bash(mcp-lazy-gateway common add:*)"
    ],
    "ask": [
      "Bash(mcp-lazy-gateway policy undeny:*)",
      "Bash(mcp-lazy-gateway policy reset:*)",
      "Bash(mcp-lazy-gateway profile remove-project:*)",
      "Bash(mcp-lazy-gateway profile remove-server:*)",
      "Bash(mcp-lazy-gateway profile delete:*)",
      "Bash(mcp-lazy-gateway common remove:*)",
      "Bash(mcp-lazy-gateway * policy undeny *)",
      "Bash(mcp-lazy-gateway * policy reset *)",
      "Bash(mcp-lazy-gateway * profile remove-project *)",
      "Bash(mcp-lazy-gateway * profile remove-server *)",
      "Bash(mcp-lazy-gateway * profile delete *)",
      "Bash(mcp-lazy-gateway * common remove *)"
    ],
    "deny": [
      "Read(~/.config/mcp-lazy-gateway/servers.json)",
      "Edit(~/.config/mcp-lazy-gateway/servers.json)"
    ]
  }
}
```

- The `deny` rules are the guard; keep them and review any change to them. Read and Edit rules do not stop
  everything a shell can do.
- The `allow` rules hold because `--config` and `--state-dir` are accepted only **before** the subcommand
  (`mcp-lazy-gateway --config PATH policy show`); after it they are an error. Versions before 0.4.0 accepted them
  after the subcommand, so `allow` rules did not hold there.
- The `* ... *` forms of the `ask` rules cover global flags before the subcommand, so a leading option cannot skip
  the prompt. A command prefixed with environment variables (`XDG_STATE_HOME=... mcp-lazy-gateway ...`) falls
  outside the `allow` rules and prompts.

Details: [command line](https://abt.nz/mcp-lazy-gateway/en/docs/cli/) and
[security](https://abt.nz/mcp-lazy-gateway/en/docs/security/).

## Threat model, in short

Defended against: a model steered by a child server's output (the policy is outside its reach and child text is
labelled untrusted with a nonce); leakage of config secrets through text the gateway writes (known secret values
are scrubbed); a call executed twice; mix-ups between servers; forged OAuth logins and text that passes itself off
as the gateway's.

Not defended: login CSRF through the agent's context (open an OAuth URL only when you started the login, and check
the account before you approve); a local attacker or anyone who can read your config or state directory; what an
allowed tool does. The full model: [security](https://abt.nz/mcp-lazy-gateway/en/docs/security/).

## Changes

See [CHANGELOG.md](CHANGELOG.md).

## Releasing

For maintainers. The version in `Cargo.toml` is the plain `X.Y.Z`. A tag `vX.Y.Z-rcN` builds the binaries and
creates a GitHub pre-release; a tag `vX.Y.Z` does the same, then publishes to crates.io through the GitHub
environment `crates-io` with crates.io Trusted Publishing (OIDC, no stored token). `.github/workflows/release.yml`
fails if the tag does not match `Cargo.toml` or if `CHANGELOG.md` has no section for a final tag.
A final tag also publishes `server.json` to the [MCP Registry](https://registry.modelcontextprotocol.io) through
GitHub OIDC; `server.json` must carry the same version as `Cargo.toml`.

mcp-lazy-gateway is developed with [sessions](https://abt.nz/sessions/en/), a shared memory and task list for AI agents.

## License

MIT, see `LICENSE`.
