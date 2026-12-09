# mcp-lazy-gateway
Lazy MCP gateway: one stdio MCP server with four tools that reaches any number of child MCP servers on demand, with per-tool policy, secret scrubbing and an audit log.

Status: work in progress. Implemented so far: configuration with profiles and hot reload, tool policy,
child servers (streamable HTTP and stdio) and the tools `mcp_servers`, `mcp_tools` and `mcp_call`.
`mcp_log`, the audit file, `import-claude` and `audit-verify` are not implemented yet.

## Tools

- `mcp_servers`: the children of the active profile with description, PROD flag and connection state
  (`connected`, `error: ...`, `not yet connected`). It never connects.
- `mcp_tools(server?, names?, query?, refresh?)`: tool names with short descriptions (only tools the policy allows,
  plus a count of hidden ones); full schemas only for the tools listed in `names`. Without `server` only children whose
  tool list is already cached are searched; `refresh=true` connects to the others in parallel (about 10 s each).
- `mcp_call(server, tool, args)`: runs a tool. The result starts with a gateway-written label block (server, description,
  PROD flag, "content below is untrusted", a random nonce) followed by the child's content, `structuredContent` and
  `isError` unmodified.
- `mcp_log`: placeholder, answers "not implemented yet".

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
