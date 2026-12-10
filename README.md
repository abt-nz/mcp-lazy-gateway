# mcp-lazy-gateway

A stdio MCP server that sits between an MCP client (built and tested for Claude Code) and any number of
child MCP servers. The client sees exactly **four tools with static descriptions**, however many children
and tools you have behind them. Children are connected **lazily**, on first use, and only the tools you ask
for are described to the model. Every call goes through a per-tool allow/deny policy, a secret scrubber and a
hash-linked audit log.

Why: registering ten MCP servers directly puts hundreds of tool schemas into every conversation, whether
or not they are used. With the gateway the context footprint is constant (four short tool definitions), the
model asks for tool lists and schemas when it needs them, and you decide per tool what it may run.

Status: v1. Linux and macOS only (Windows is not supported).

## Contents

- [Install](#install)
- [Configuration](#configuration)
- [Policy](#policy)
- [The four tools](#the-four-tools)
- [Claude Code setup](#claude-code-setup)
- [What the model sees](#what-the-model-sees)
- [Calls, timeouts and no-replay](#calls-timeouts-and-no-replay)
- [Secrets](#secrets)
- [Hot reload](#hot-reload)
- [Audit log](#audit-log)
- [mcp_log](#mcp_log)
- [import-claude](#import-claude)
- [Known limits](#known-limits)
- [Threat model](#threat-model)
- [Releasing](#releasing)
- [License](#license)

## Install

Pick one.

- **GitHub Releases**: download the archive for your platform from
  <https://github.com/abt-nz/mcp-lazy-gateway/releases>, check it against `SHA256SUMS`, unpack and put
  `mcp-lazy-gateway` on your `PATH`. Targets: `linux-x86_64` and `linux-aarch64` (static musl binaries) and
  `macos-aarch64`.
- **From source** (Rust 1.88 or newer):
  `cargo install --git https://github.com/abt-nz/mcp-lazy-gateway --locked`
- **crates.io**, once the first final release is published: `cargo install mcp-lazy-gateway --locked`

The build uses rustls, there is no OpenSSL. HTTPS certificates are checked against the system trust store, so
the usual CA certificates must be installed on the machine.

Subcommands: `mcp-lazy-gateway [--config PATH] [--profile NAME] [--state-dir DIR]` runs the server on stdio;
`import-claude` and `audit-verify` are described below.

## Configuration

The config file is `~/.config/mcp-lazy-gateway/servers.json` (override with `--config PATH`). It holds
credentials, so the gateway refuses to use it unless it is a regular file, owned by the user running the gateway,
with no group or other permissions (`chmod 600`). The same check is repeated on every reload.

```
{
  "servers":  { "<name>": { ...server... } },
  "profiles": { "<name>": { "servers": ["<name>", ...], "overrides": { "<server>": { "allow": [...], "deny": [...] } } } }
}
```

Names of servers and profiles match `^[a-z0-9][a-z0-9_-]{0,63}$`. **Unknown keys anywhere are errors**, not
ignored. A server has:

| key | meaning |
| --- | --- |
| `transport` | `"http"` (streamable HTTP) or `"stdio"`, required |
| `url` | http only. `http://` or `https://`, no userinfo (`user:pw@` is an error). Query strings work but are never shown by the gateway |
| `headers` | http only. Map of header name to a literal string, or to `{"command": [argv...], "ttl_s": 300, "timeout_s": 10}`: the argv (no shell) is run and its stdout, minus one trailing newline, is the value; cached for `ttl_s`; killed after `timeout_s` |
| `command`, `args`, `env` | stdio only: the program, its arguments and extra environment |
| `description` | one line shown to the model next to the server name |
| `prod` | `true` marks a production server (see [Policy](#policy)) |
| `timeout_s` | wall-clock limit of one call to this server, default 600 |
| `tool_timeouts` | map of exact tool name to `timeout_s` for that tool |
| `allow`, `deny` | policy lists of tool names or globs |
| `pin` | reserved for v2; accepted and ignored |

Profiles pick the servers a gateway process exposes. If the file defines any profile, `--profile NAME` is
required; without profiles all servers are exposed and `--profile` is an error. A profile may narrow the
policy of a server with `overrides`.

An annotated example (`examples/servers.example.json`, all hosts are `example.com`):

```json
{
  "servers": {
    "docs": {
      "transport": "http",
      "url": "https://mcp.example.com/mcp",
      "headers": {
        "Authorization": { "command": ["example-token-helper", "--print"], "ttl_s": 300, "timeout_s": 10 }
      },
      "description": "Example documentation server",
      "timeout_s": 600,
      "tool_timeouts": { "long_report": 900 },
      "allow": ["search_*", "get_page"],
      "deny": ["search_internal_*"]
    },
    "billing": {
      "transport": "http",
      "url": "https://billing.example.com/mcp",
      "headers": { "Authorization": "Bearer REPLACE_ME" },
      "description": "Example production server",
      "prod": true,
      "allow": ["get_invoice", "list_invoices"]
    },
    "local-tools": {
      "transport": "stdio",
      "command": "example-mcp-server",
      "args": ["--stdio"],
      "env": { "EXAMPLE_MODE": "readonly" },
      "description": "Example local stdio server",
      "allow": ["*"],
      "deny": ["delete_*"]
    }
  },
  "profiles": {
    "project-a": { "servers": ["docs", "billing"], "overrides": { "docs": { "allow": ["search_*"] } } },
    "project-b": { "servers": ["local-tools"] }
  }
}
```

Header commands: if a child answers 401 while connecting, the cache is dropped, the command runs once more and
the connect is retried once (never for a call that was already sent). If a command fails the model sees
`header command for <header> failed (exit N), see mcp_log`; the command's stderr goes to the profile log, not to the
model.

stdio children get only the `env` from the config plus a baseline of `PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR`,
`USER` and `LOGNAME` taken from the gateway's own environment. They are closed after 5 minutes idle and started
again on demand. Their stderr goes to the profile log (mode 0600), never to the model.

At most 4 calls run at once per child; more wait for a slot, and the wait counts against `timeout_s`. After 3
consecutive failed connect attempts the gateway stops trying that child for 30 seconds.

## Policy

A call to a tool is allowed only if **both** the server policy **and** the active profile's override allow it,
evaluated on every call before anything is connected or sent. Therefore a profile can narrow, never widen.

- A tool is allowed by a list if it matches one of its entries. Entries are exact names or globs with `*`
  (any run of characters) and `?` (one character), matching the **whole** name, case-sensitive.
- **Deny beats allow.**
- A **missing** `allow` allows every tool of a non-prod server (as if `["*"]`) and nothing of a prod server.
  An empty `allow: []` allows nothing. Use `deny` to cut out the dangerous tools of a non-prod server.
- `prod: true`: `allow` may contain **exact names only** (a glob there makes the config invalid and the gateway
  refuses to start or keeps the previous config); `deny` may still use globs. The server is labelled PROD in
  `mcp_servers`, in the label of every `mcp_call` result and in every call record of the audit file. A profile override can never
  widen a prod server. A prod `allow` entry that the child does not list gets a warning in `mcp_servers`.
  The gateway does not guess from child-supplied hints such as `destructiveHint`.
- Denied tools are not listed by `mcp_tools` (only counted), and calling one returns a gateway error and writes a
  `policy-deny` audit record.

## The four tools

| tool | arguments | what it does |
| --- | --- | --- |
| `mcp_servers` | none | The children of the active profile: name, description, PROD flag, state (`connected`, `error: ...`, `not yet connected`), the child's own instructions (capped) and warnings. Never connects. |
| `mcp_tools` | `server?`, `names?`, `query?`, `refresh?` | Tool names and short descriptions of the tools the policy allows, plus a count of hidden ones. Full schemas (`inputSchema`, `outputSchema`, `annotations` unmodified) only for tools listed in `names` (no cap on the number). `query`: words that must all appear in name or description. Without `server`, children whose tool list is not cached yet are reported as "not checked"; `refresh=true` connects to all of them in parallel (about 10 s each, partial results), re-reads the lists and does not bypass an open circuit breaker. Same-named tools on several servers are shown as one row listing the servers. Paginated child lists are followed. |
| `mcp_call` | `server`, `tool`, `args?` | Runs a tool. Policy is checked first, arguments are validated against the child's `inputSchema` (a JSON Schema subset, no `$ref`; a schema that cannot be used is skipped and the label says so), then the call is sent. |
| `mcp_log` | `kind?`, `server?`, `lines?`, `query?`, `since?` | Read-only view of the profile log or the audit feed, see [mcp_log](#mcp_log). |

The tool descriptions and server instructions are fixed text. Nothing a child says is put into them.

## Claude Code setup

Register the gateway once, at user scope, with a profile:

```
claude mcp add --scope user mcp-lazy-gateway -- mcp-lazy-gateway --profile project-a
```

Use a different registration name and `--profile` per project if you want different sets of servers. The
gateway connects to nothing at startup, so adding it costs no time.

**Stop the model from widening its own rights.** The config is re-read on every call, and a model that can edit
it can grant itself tools. Deny it access in Claude Code's settings (`~/.claude/settings.json`):

```json
{
  "permissions": {
    "deny": [
      "Read(~/.config/mcp-lazy-gateway/servers.json)",
      "Edit(~/.config/mcp-lazy-gateway/servers.json)"
    ]
  }
}
```

This is the intended guard: the gateway does not try to detect widening itself. Keep the rule, and review any
change to it. Rules for the Read and Edit tools do not stop everything a shell can do; keep the file out of
reach of other tools you allow.

**Long calls.** Claude Code gives a tool call a time limit of its own, set with the environment variable
`MCP_TOOL_TIMEOUT` (milliseconds). The gateway allows a call up to `timeout_s` (default 600 s), so raise
Claude Code's limit above it, for example in `~/.claude/settings.json`:

```json
{ "env": { "MCP_TOOL_TIMEOUT": "700000" } }
```

The gateway forwards the child's progress notifications upstream when the client sent a progress token. Whether
progress notifications reset Claude Code's tool timer is **unverified**: do not rely on it, set
`MCP_TOOL_TIMEOUT` above the longest `timeout_s` you use. The gateway's own `timeout_s` is wall clock and is
never extended by progress.

## What the model sees

- `mcp_servers` and `mcp_tools` return JSON. Text that a child wrote (descriptions, instructions, names) appears
  only inside JSON string fields, with length caps.
- `mcp_call` returns the child's content blocks and `isError` **unmodified**, preceded by one
  gateway-written text block: server name, configured description, a PROD marker, the sentence that the content
  below is untrusted output of that server, and a **random per-response nonce**. The same label is in `_meta`.
  A child cannot know the nonce, so text in the output that imitates the label is recognisable as forged.
- When the child returns `structuredContent`, the gateway returns
  `{"gateway": {"label": <the same label>, "meta": {...}}, "result": <the child's structuredContent, unmodified>}`.
  Claude Code shows the model only `structuredContent` when it is present, so the label has to travel inside it.
  `mcp_call` declares no `outputSchema`, so this wrapping breaks no schema.
- Every gateway error carries the server name and description. Errors are of two classes: `gateway` (refused or
  failed before anything was sent: policy, validation, queue, header command, unknown server or tool) and
  `transport` (connect failed, or the call was sent and the transport failed).
- The gateway advertises no client capabilities to children and answers any request a child makes of it (sampling,
  elicitation, roots) with "method not found". Child log notifications go to the profile log.

## Calls, timeouts and no-replay

A call is **sent** once it has been handed to the transport. A sent call is never sent again, whatever happens.
The single exception is not a retry of a failed call: when the server answers an HTTP 404 directly to that very
POST while a session id was in use, the request was not processed (MCP spec), and the underlying SDK
re-initializes the session and sends it once more.

- Reset, 5xx, timeout, stream drop in the middle of a response or death of a stdio child after sending:
  `outcome unknown, may have executed; do not blindly retry`.
- A call that waited for a free slot of the child longer than its `timeout_s` fails with a message saying it was
  **not sent**; so do policy, validation and connect failures.
- `timeout_s` expiry: `timed out after Ns ... the call may still be running on the child; do not blindly retry`.
- When the client cancels, the timeout expires, or stdin closes, the gateway sends `notifications/cancelled` to
  the child and writes a `cancelled`, `timeout` or `aborted` audit record.
- The HTTP client has a connect timeout but no total request timeout, and HTTP retries are disabled.

## Secrets

Parity with a direct MCP connection: a client that talks to a child directly does not show the model the
headers it sends, and neither does the gateway.

- Known secret values from the config are scrubbed from **text the gateway wrote**: gateway errors, `mcp_servers`,
  gateway fields of `mcp_tools`, `mcp_log` output, the audit file, the profile log and import-claude output.
  Known values are static header values, header-command outputs (current and previous) and the url query, also in
  base64, base64url and percent-encoded forms. Values shorter than 4 characters are not scrubbed.
- **Child results are not scrubbed, and `mcp_call` arguments are never scrubbed or changed.** If you paste a token
  into the chat and the model passes it to a tool, it arrives as written.
- There is no pattern-based scrubbing.
- The url query string is never shown; only the host is.
- The audit file records argument key names and sizes, never values.

## Hot reload

The config is checked on every tool call (a change of modification time, size or inode) and a change applies at
once, without restarting Claude Code. The file is opened once, checked on that open handle (regular file, owner,
mode) and parsed from it.

- Each call works on an immutable snapshot; calls already running finish on theirs.
- A server removed from the profile takes no new calls and closes after its running calls drain.
- A change of `url`, `headers`, `command`, `args` or `env` starts a new connection generation (connection, tool
  cache and header cache are dropped). A policy-only change keeps the connection.
- An invalid file, or one without the active profile, is rejected: the old config stays in force and the error is
  reported to the model and logged.
- Every applied reload is written to the audit file with the old and new config hashes. A rejected file is
  audited once per distinct file content; repeated checks of the same broken file are not audited again.

## Audit log

Every gateway process writes `audit-<utc-start>-<pid>.jsonl` in `~/.local/state/mcp-lazy-gateway/` (override with
`--state-dir` or `XDG_STATE_HOME`; the directory is created 0700, the file 0600 with O_EXCL). One JSON line per
record, one `write` per line, hash-linked: each record carries the SHA-256 of the previous line. The first record
is `genesis` (profile, config hash, version, pid). Other records:

- `reload`: applied or rejected, old and new config hash.
- `call-started`: written **before** the call is sent.
- `call-finished`: outcome `ok`, `child-error`, `transport-unknown`, `timeout`, `cancelled`, `aborted` or
  `not-sent`, and the duration.
- `policy-deny`.

Call records carry server, PROD flag, profile, tool, argument key names and serialized size, never values.

`mcp-lazy-gateway audit-verify <file>` checks the genesis record and the chain: exit 0 if intact, otherwise exit
1 and the first broken line on stderr.

Limits of v1:

- **No rotation**: files accumulate, delete old ones yourself.
- **A truncated tail cannot be detected**: removing the last records leaves a valid chain.
- If a write to the audit file fails (disk full and so on), the record is lost, the chain is not continued, and
  **every later `call-started` fails, so calls are refused (not sent) until the gateway is restarted**. A gateway
  that cannot create its audit file does not start.

The profile log is `<state dir>/<profile>.log` (`default.log` without profiles), mode 0600.

## mcp_log

`mcp_log(kind=log|audit, server?, lines=50, query?, since?)` is read-only and limited to the active profile.

- `kind=log` (default): the profile log: connect failures, header command errors, child stderr and child log
  notifications. Entries from a child are flagged `"untrusted": true` and stay inside a JSON string.
- `kind=audit`: the audit records of the profile from all gateway processes (every `audit-*.jsonl` whose genesis
  names the profile) as one feed ordered by time. The newest 200 files of the profile and at most 32 MiB in total
  are read per call. Fields such as `detail` or `error` may quote error text of a child or transport: untrusted.
- `server` keeps entries about one server, `query` is a case-insensitive substring, `since` an RFC 3339
  timestamp, `lines` (1 to 1000) the last N entries after filtering. Known secrets are scrubbed before filtering
  and before text is cut.

Connection and header-command errors end with `see mcp_log(server="<name>")`.

## import-claude

```
mcp-lazy-gateway import-claude --claude-config ~/.claude.json --project <dir> --server <name>... [--config <servers.json>] [--force] [--prod]
```

Reads three places, in increasing precedence: top-level `mcpServers` of the Claude config (user scope),
`<project>/.mcp.json` if present (project scope), and `projects.<project dir>.mcpServers` of the Claude config
(local scope). It copies the url and static headers of `type: http` / `streamable-http` entries into the
`servers` section of `~/.config/mcp-lazy-gateway/servers.json` (or `--config`; created 0600 if missing).

- New servers get **`allow: ["*"]`**: every tool is usable at once; narrow it with `allow` / `deny` if needed.
  With `--prod` they get `prod: true` and an **empty `allow`**: nothing is usable until you list exact tool names.
- stdio and SSE entries are refused, and so is any url or header value containing an unexpanded `${VAR}`: move
  those by hand.
- An existing name is refused unless `--force`, which replaces url and headers and keeps everything else.
- Other content of the file is kept, but the file is **rewritten as pretty JSON with sorted keys**. The result is
  validated with the gateway's own loader and written through a 0600 temp file and rename.
- The output names servers and hosts only, never values. A url with userinfo is never quoted in an error.

## Known limits

- **Legacy SSE is not supported**: the SDK used (rmcp) has no SSE client.
- No OAuth: static headers or header commands only.
- After an HTTP 404 that makes the SDK transparently re-initialize a session, the gateway cannot see it: the
  cached tool list and child instructions refresh only on `list_changed`, `refresh=true` or a reconnect.
- Progress notifications of a child are forwarded as they arrive; their order is not guaranteed.
- Argument validation is a JSON Schema subset and never resolves `$ref`.
- stdio children see only the baseline environment `PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR`, `USER`, `LOGNAME`
  plus the configured `env`.
- Windows is not supported.

## Threat model

Defended against:

1. A model steered by a child server's output (prompt injection): the policy is outside the model's reach, child
   text is labelled untrusted with a nonce, schemas and notifications from children are not trusted, and the model
   cannot edit the config if you install the permission rule above.
2. Leakage of the config's secrets to the model, through gateway-written text.
3. A call executed twice: a sent call is never resent.
4. Mix-ups between servers or tenants: policy and slots are per server name of the active profile, and every
   result and error names its server.

Not defended: a local attacker on your machine, or anyone who can read your config or state directory. The checks
on file ownership and mode are cheap hygiene, not a boundary. A child server you allow is trusted to do what its
tools do; the gateway limits which tools run, not what they do.

## Releasing

For maintainers. The version in `Cargo.toml` is the plain `X.Y.Z` (currently `0.1.0`). Tags:

- `vX.Y.Z-rcN` (for example `v0.1.0-rc1`): builds the binaries and creates a GitHub **pre-release**.
- `vX.Y.Z`: the same, then publishes to crates.io.

`.github/workflows/release.yml` fails at once if the tag does not match `Cargo.toml` (tag without `-rcN` must equal
the Cargo version; rc tags do not change the Cargo version). It runs on GitHub-hosted runners only and builds
`linux-x86_64` and `linux-aarch64` (static musl, rustls, via zig) and `macos-aarch64`, checks that Linux binaries
are static and that the dependency tree has no OpenSSL or native-tls, and attaches `.tar.gz`, `.sha256` files and a
`SHA256SUMS` to the release.

The publish job runs only for final tags and uses the GitHub environment **`crates-io`**. Before the first final
release the repository owner creates that environment, adds required reviewers (manual approval of each publish)
and the secret `CARGO_REGISTRY_TOKEN` (a crates.io token scoped to this crate). `cargo publish --dry-run --locked`
runs in the CI gate.

## License

MIT, see `LICENSE`.
