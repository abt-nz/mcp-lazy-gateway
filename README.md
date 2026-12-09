# mcp-lazy-gateway
Lazy MCP gateway: one stdio MCP server with four tools that reaches any number of child MCP servers on demand, with per-tool policy, secret scrubbing and an audit log.

Status: work in progress. Implemented so far: configuration with profiles and hot reload, tool policy,
child servers (streamable HTTP and stdio) and the tools `mcp_servers`, `mcp_tools` and `mcp_call`.
`mcp_log`, the hash-linked audit file, `import-claude` and `audit-verify` are implemented too (see below).

## Tools

- `mcp_servers`: the children of the active profile with description, PROD flag and connection state
  (`connected`, `error: ...`, `not yet connected`). It never connects.
- `mcp_tools(server?, names?, query?, refresh?)`: tool names with short descriptions (only tools the policy allows,
  plus a count of hidden ones); full schemas only for the tools listed in `names`. Without `server` only children whose
  tool list is already cached are searched; `refresh=true` connects to the others in parallel (about 10 s each).
- `mcp_call(server, tool, args)`: runs a tool. The result starts with a gateway-written label block (server, description,
  PROD flag, "content below is untrusted", a random nonce) followed by the child's content, `structuredContent` and
  `isError` unmodified.
- `mcp_log(kind?, server?, lines?, query?, since?)`: the gateway log and the audit feed of the active profile (see below).

## Transports

- Streamable HTTP, with literal header values or header commands (argv, no shell).
- stdio: `command`, `args` and `env`. The child gets only the configured `env` plus `PATH`, `HOME`, `LANG`, `LC_ALL`,
  `TMPDIR`, `USER` and `LOGNAME`; its stderr goes to the profile log (mode 0600), never to the model.
- Legacy SSE is not supported: the pinned `rmcp` SDK ships no client for it.

## Calls

- A call that was handed to the transport is never sent again. The one exception is rmcp's re-initialize and single
  resend after an HTTP 404 that answers that very POST while a session id was in use (the server did not process it).
  After a reset, a 5xx, a timeout, a dropped stream or the death of a stdio child the result says
  "outcome unknown, may have executed; do not blindly retry".
- `timeout_s` (per server, overridable per tool in `tool_timeouts`, default 600) is wall clock and is not extended by
  progress. Waiting for a free slot of the child counts against it and ends with "not sent".
- On upstream cancel, timeout or stdin EOF the gateway sends `notifications/cancelled` to the child.

## Known limits

- Progress notifications of a child are forwarded upstream as they arrive; their order is not guaranteed.
- Argument validation is a JSON Schema subset; `$ref` is never resolved and a schema that does not fit is skipped
  (the label says so).

## mcp_log

`mcp_log(kind=log|audit, server?, lines=50, query?, since?)` is read-only and shows the active profile only.

- `kind=log` (default): the profile log (`<state dir>/<profile>.log`, mode 0600): connect failures, header command
  errors, child stderr and child log notifications. Each entry is a JSON object; text written by a child (`stderr`,
  `child-log`) is flagged `"untrusted": true, "source": "child"` and stays inside its JSON string field.
- `kind=audit`: the audit records of the active profile from all gateway processes (every `audit-*.jsonl` file whose
  genesis record names the profile) as one feed ordered by time.
- `server` keeps entries about that server, `query` is a case-insensitive substring, `since` an RFC 3339 timestamp,
  `lines` (1 to 1000) the last N entries after filtering. Known config secrets are scrubbed from the output.

Connection and header command errors end with `see mcp_log(server="<name>")`.

## Audit

Every gateway process writes `audit-<utc-start>-<pid>.jsonl` in `~/.local/state/mcp-lazy-gateway/` (override with
`--state-dir` or `XDG_STATE_HOME`; the directory is created 0700, the file 0600 with O_EXCL). One line per record, one
`write` per line, hash-linked: each record carries the SHA-256 of the previous line. The first record is `genesis`
(profile, config hash, gateway version, pid). Records: `reload` (applied or rejected, old and new config hashes),
`call-started` (written before the call is sent), `call-finished` (outcome `ok`, `child-error`, `transport-unknown`,
`timeout`, `cancelled`, `aborted` or `not-sent`, duration) and `policy-deny`; each with server, PROD flag, profile, tool,
argument key names and the serialized argument size, never values. Text is scrubbed of known config secrets.

- If the `call-started` record cannot be written the call is refused and not sent (error class gateway); the failure
  is logged. A gateway that cannot create its audit file does not start.
- No rotation in v1: delete old files yourself. A truncated tail cannot be detected by `audit-verify`.

`mcp-lazy-gateway audit-verify <file>` checks the genesis record and the chain; exit 0 if intact, otherwise exit 1 and
the first broken line number on stderr.

## import-claude

```
mcp-lazy-gateway import-claude --claude-config ~/.claude.json --project <dir> --server <name>... [--config <servers.json>] [--force]
```

Reads, in this order of increasing precedence: top-level `mcpServers` of the Claude config (user scope),
`<project>/.mcp.json` if present (project scope) and `projects.<project dir>.mcpServers` (local scope). It copies the
url and static headers of `type: http` / `streamable-http` entries into the `servers` section of the target
(default `~/.config/mcp-lazy-gateway/servers.json`, created with mode 0600 if missing). Imported servers have an empty
`allow`: every tool is denied until you list tool names. Other content of the file (profiles, other servers) is kept;
the file is rewritten as pretty JSON with sorted keys. An existing name is refused without `--force`; with `--force`
only url and headers are replaced and policy and other settings are kept. stdio and SSE entries and values with an
unexpanded `${VAR}` are refused (move them by hand). The result is validated with the gateway's own loader before it
replaces the file (0600 temp file in the same directory, fsync, rename). Output names servers and hosts only.

- After an HTTP 404 that makes rmcp transparently re-initialize the session, the gateway cannot detect it: the cached
  tool list and the child instructions are refreshed only on `list_changed`, `refresh=true` or a reconnect.
