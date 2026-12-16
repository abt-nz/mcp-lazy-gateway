# mcp-lazy-gateway

A stdio MCP server that sits between an MCP client (built and tested for Claude Code) and any number of
child MCP servers. The client sees exactly **four tools with static descriptions**, however many children
and tools you have behind them. Children are connected **lazily**, on first use, and only the tools you ask
for are described to the model. Every call goes through a per-tool allow/deny policy, a secret scrubber and a
hash-linked audit log.

Why: registering ten MCP servers directly puts hundreds of tool schemas into every conversation, whether
or not they are used. With the gateway the context footprint is constant (four short tool definitions), the
model asks for tool lists and schemas when it needs them, and you decide per tool what it may run.

Status: version 0.4. Linux and macOS only (Windows is not supported).

## Contents

- [Install](#install)
- [Configuration](#configuration)
- [Profiles](#profiles)
- [Policy](#policy)
- [The policy command](#the-policy-command)
- [The profile and common commands](#the-profile-and-common-commands)
- [OAuth servers](#oauth-servers)
- [The four tools](#the-four-tools)
- [Claude Code setup](#claude-code-setup)
- [What the model sees](#what-the-model-sees)
- [Calls, timeouts and no-replay](#calls-timeouts-and-no-replay)
- [Secrets](#secrets)
- [Hot reload](#hot-reload)
- [Audit log](#audit-log)
- [mcp_log](#mcp_log)
- [import-claude](#import-claude)
- [Upgrading from 0.1.0-rc3](#upgrading-from-010-rc3)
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
- **crates.io**: `cargo install mcp-lazy-gateway --locked`

The build uses rustls, there is no OpenSSL. HTTPS certificates are checked against the system trust store, so
the usual CA certificates must be installed on the machine.

Subcommands: `mcp-lazy-gateway [--config PATH] [--profile NAME] [--state-dir DIR]` runs the server on stdio;
`policy`, `profile`, `common`, `auth`, `server`, `import-claude` and `audit-verify` are described below.
`--config` and `--state-dir` are accepted only before the subcommand (`mcp-lazy-gateway --config PATH policy show`);
after it they are an error.

## Configuration

The config file is `~/.config/mcp-lazy-gateway/servers.json` (override with `--config PATH`). It holds
credentials, so the gateway refuses to use it unless it is a regular file, owned by the user running the gateway,
with no group or other permissions (`chmod 600`). The same check is repeated on every reload.

```
{
  "servers":  { "<name>": { ...server... } },
  "common":   ["<server>", ...],
  "profiles": { "<name>": { "servers": ["<name>", ...], "projects": ["/abs/dir", ...],
                            "overrides": { "<server>": { "allow": [...], "deny": [...] } } } }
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
| `prod` | `true` labels a production server (a label only, see [Policy](#policy)) |
| `timeout_s` | wall-clock limit of one call to this server, default 600 |
| `tool_timeouts` | map of exact tool name to `timeout_s` for that tool |
| `allow`, `deny` | policy lists of tool names or globs |
| `pin` | reserved for v2; accepted and ignored |
| `auth` | http only. `"oauth"`: the gateway logs in with OAuth, see [OAuth servers](#oauth-servers). Not together with an `Authorization` header |
| `oauth` | http only, needs `"auth": "oauth"`: `scopes` (list), `client_id` (a client registered by hand), `redirect_uri` (loopback, with a port) |

Profiles and `common` pick the servers a gateway process exposes, see [Profiles](#profiles). A profile may
narrow the policy of a server with `overrides`.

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
  "common": ["local-tools"],
  "profiles": {
    "project-a": {
      "servers": ["docs", "billing"],
      "projects": ["/home/me/src/project-a"],
      "overrides": { "docs": { "allow": ["search_*"] } }
    },
    "project-b": { "servers": ["local-tools"], "projects": ["/home/me/src/project-b"] }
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

## Profiles

Register the gateway **once, at user scope, without `--profile`**; the profile then follows the directory Claude
Code runs in. The profile is chosen once, when the gateway starts:

1. `--profile NAME`, if given (an unknown name is an error);
2. otherwise the profile with the **longest** `projects` entry that contains the working directory. Paths are
   compared **component-wise** (`/p/work` matches `/p/work/sub` but not `/p/work2`), after canonicalizing both
   sides (symlinks resolved; an entry that does not exist is normalized lexically);
3. otherwise **no profile**: only the `common` servers.

There is no fallback default profile. The servers visible in a profile are `common` plus the profile's
`servers`. For backward compatibility a config that defines **neither profiles nor `common`** exposes every
server.

- `projects` entries are absolute paths. The same directory in two profiles is a config error, and so is an
  unknown server in `common` or in a profile.
- `overrides` may name the profile's servers and the `common` servers.
- The profile is **pinned** for the life of the gateway process: a reload never selects again. If the pinned
  profile disappears from the file, the reload is rejected and the old config stays in force.
- `mcp_servers` reports `profile`, `selectedBy` (`flag`, `cwd` or `none`) and `matchedProject` (the `projects`
  entry that matched); the genesis record of the audit file carries the same as `profile`, `selected_by` and
  `matched_project`.

Servers keep unique, honest names (for example `sessions-work` and `sessions-home`); there are no aliases.

**What to put behind the gateway.** Heavy or rarely used servers. A server whose own instructions matter in
every session (for example a per-project `sessions`-like server) is better registered with Claude Code directly,
per project, so its instructions reach the model without a gateway call.

## Policy

A call to a tool is allowed only if **both** the server policy **and** the active profile's override allow it,
evaluated on every call before anything is connected or sent. Therefore a profile can narrow, never widen.
The model is "everything minus exceptions".

- A tool is allowed by a list if it matches one of its entries. Entries are exact names or globs with `*`
  (any run of characters) and `?` (one character), matching the **whole** name, case-sensitive.
- **Deny beats allow.**
- A **missing** `allow` allows every tool (as if `["*"]`), for every server, prod or not. An empty `allow: []`
  allows nothing. Use `deny` to cut out the dangerous tools.
- `prod: true` is a **label only**: the server is labelled PROD in `mcp_servers`, in the label of every
  `mcp_call` result and in every call record of the audit file. It does not change the policy; globs are legal
  in `allow` and `deny` of any server. The gateway does not guess from child-supplied hints such as
  `destructiveHint`.
- Denied tools are not listed by `mcp_tools` (only counted), and calling one returns a gateway error and writes a
  `policy-deny` audit record.

## The policy command

```
mcp-lazy-gateway [--config PATH] [--state-dir DIR] policy show [<server>]
mcp-lazy-gateway [--config PATH] [--state-dir DIR] policy deny <server> <glob>...
mcp-lazy-gateway [--config PATH] [--state-dir DIR] policy undeny <server> <glob>...
mcp-lazy-gateway [--config PATH] [--state-dir DIR] policy reset <server>
```

- `show` prints, per server, the name, the host (no url path or query; `stdio` for stdio servers), the PROD
  label, `allow` and `deny`. It never prints header, env or argument values.
- `deny` adds globs to the server's `deny` list (narrows). A glob that is already there is a no-op with a message.
- `undeny` removes globs from `deny` (widens). A glob that is not there is an error and nothing changes.
- `reset` removes the server's `allow` and `deny` (widens: every tool is allowed).
- There is no `policy allow`: edit `allow` by hand if you need an allow list. Only server-level lists are edited;
  profile `overrides` stay hand edits. An unknown server is an error.

Every edit takes an exclusive `flock` on the sibling lock file `servers.json.lock`, reads the file with the
gateway's checks, changes only `servers.<name>.allow` / `deny`, validates the result with the gateway's own loader,
writes it through a 0600 temp file, fsync and rename (the file is rewritten as pretty JSON with sorted keys),
prints the lists before and after, and writes a hash-linked `policy-edit` audit record (server, op, globs, pid) to
a new audit file in the state dir. `mcp_log kind=audit` shows these records in every profile; `audit-verify`
checks the file. Running gateways pick the change up on their next call (hot reload).

**This is a convenience and an audit path, not the enforcement.** The gateway enforces whatever the file says;
what keeps a model from widening its own rights is Claude Code's permission settings. A suggested setup in
`~/.claude/settings.json`:

```json
{
  "permissions": {
    "allow": [
      "Bash(mcp-lazy-gateway policy show:*)",
      "Bash(mcp-lazy-gateway policy deny:*)"
    ],
    "ask": [
      "Bash(mcp-lazy-gateway policy undeny:*)",
      "Bash(mcp-lazy-gateway policy reset:*)",
      "Bash(mcp-lazy-gateway * policy undeny *)",
      "Bash(mcp-lazy-gateway * policy reset *)"
    ],
    "deny": [
      "Read(~/.config/mcp-lazy-gateway/servers.json)",
      "Edit(~/.config/mcp-lazy-gateway/servers.json)"
    ]
  }
}
```

The `ask` rules come in two forms: the second covers global flags before the subcommand
(`mcp-lazy-gateway --config ... policy undeny ...`), so a leading option cannot skip the prompt. The `allow`
rules have no such form on purpose: a `*` there would allow any option, and `--state-dir` would move the audit
record out of the main feed while `--config` would edit another file unasked. Calls with global flags before the
subcommand then prompt, or go through the auto mode check. Since the gateway accepts `--config` and `--state-dir`
only before the subcommand, an `allow` rule with the prefix `mcp-lazy-gateway policy deny` cannot be followed by
either flag (`mcp-lazy-gateway policy deny srv x --config /other.json` is an error, not a bypass of the rule).
This needs `mcp-lazy-gateway` 0.4.0 or newer; older versions accepted both flags after the subcommand, so the
`allow` rules above did not hold for them. Checked with Claude Code in auto mode: **without** an `ask`
rule, auto mode ran `policy undeny` with no prompt; **with** the rules above it asked the operator first. If you
want the widening commands to be yours only, put them under `deny` instead and run them yourself.

## The profile and common commands

```
mcp-lazy-gateway [--config PATH] [--state-dir DIR] profile show [<name>]
mcp-lazy-gateway [--config PATH] [--state-dir DIR] profile create <name>
mcp-lazy-gateway [--config PATH] [--state-dir DIR] profile add-project <name> <dir>
mcp-lazy-gateway [--config PATH] [--state-dir DIR] profile remove-project <name> <dir>
mcp-lazy-gateway [--config PATH] [--state-dir DIR] profile add-server <name> <server>...
mcp-lazy-gateway [--config PATH] [--state-dir DIR] profile remove-server <name> <server>...
mcp-lazy-gateway [--config PATH] [--state-dir DIR] profile delete <name> [--force]
mcp-lazy-gateway [--config PATH] [--state-dir DIR] common add <server>...
mcp-lazy-gateway [--config PATH] [--state-dir DIR] common remove <server>...
```

They manage `profiles` and the top-level `common` list so that nobody has to read servers.json, which holds
tokens.

- `show` prints, per profile, its projects, its servers and its `overrides` lists, then `common`; with a name
  only that profile. It never prints header, env or argument values, url paths or queries. Read-only, no audit.
- `create` makes an empty profile; an existing name is an error. Profiles are only made by `create`: every other
  verb on a profile that does not exist is an error, so a typo never creates one.
- `add-project` binds a directory to a profile. The directory (relative to the working directory, symlinks
  resolved) is stored canonicalized, the way the working-directory selection compares it, and must exist. A
  directory that already belongs to **another** profile is an error naming that profile (a project belongs to
  one profile; to move it, `remove-project` there first). One already in the same profile is a no-op with a
  message.
- `remove-project` unbinds a directory, given in any form that resolves to the stored one; a directory that is
  not there is an error.
- `add-server` / `common add` add servers (widen). An unknown server is an error; a server that is already there
  is a no-op with a message. `remove-server` / `common remove` remove servers; one that is not there is an
  error. A server whose profile `overrides` would be left without the server is refused by the loader.
- `delete` removes an empty profile. A profile with projects, servers or overrides is refused unless `--force`;
  with `--force` the "before" output and the audit record show everything that was removed. Servers under
  `servers` are never touched by these commands.

The mechanics are those of the [policy command](#the-policy-command): an exclusive `flock` on
`servers.json.lock`, only the `profiles` / `common` keys changed, the result validated with the gateway's own
loader (a file the loader rejects, for instance one with an unknown key, is refused and left unchanged), a 0600
temp file, fsync and rename, the profile (or `common`) printed before and after, and a hash-linked
`profile-edit` audit record (profile or `"common"`, op, args, pid, and for `delete` what was removed) in a new
audit file in the state dir, shown by `mcp_log kind=audit` in every profile.

**Restart after an edit.** The profile of a gateway is chosen once, when it starts. Hot reload picks up the new
servers lists of the running profile, but a gateway never switches profiles: after binding or unbinding a
project, restart the Claude Code sessions concerned. Every successful edit prints this reminder.

An edit that flips the fallback (a config with neither profiles nor `common` exposes every server to sessions that
match no profile, otherwise only `common`), for instance deleting the last profile with an empty `common` or
creating the first profile, adds a `WARNING:` line to the output naming the servers those sessions now see (widened) or
lose and still see (narrowed), and
the `profile-edit` audit record gets `"fallback": "widened"` or `"narrowed"`.

Suggested Claude Code rules, next to the `policy` ones (the `deny` on reading and editing servers.json stays):

```json
{
  "permissions": {
    "allow": [
      "Bash(mcp-lazy-gateway profile show:*)",
      "Bash(mcp-lazy-gateway profile create:*)",
      "Bash(mcp-lazy-gateway profile add-project:*)",
      "Bash(mcp-lazy-gateway profile add-server:*)",
      "Bash(mcp-lazy-gateway common add:*)"
    ],
    "ask": [
      "Bash(mcp-lazy-gateway profile remove-project:*)",
      "Bash(mcp-lazy-gateway profile remove-server:*)",
      "Bash(mcp-lazy-gateway profile delete:*)",
      "Bash(mcp-lazy-gateway common remove:*)",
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

`add-server` and `common add` widen what a profile can reach; they are allowed here because the servers
themselves, and their policies, can only be added by hand or by `import-claude`. Move them to `ask` if a
model should not choose which of your configured servers it sees.

## OAuth servers

A server with `"auth": "oauth"` is reached with an OAuth 2.1 access token instead of a static header. This is how
connectors that only offer OAuth (for example `https://mcp.miro.com`) can be used through the gateway.

```json
{
  "servers": {
    "boards": {
      "transport": "http",
      "url": "https://mcp.example.com",
      "auth": "oauth",
      "oauth": { "scopes": ["boards:read", "boards:write"] }
    }
  }
}
```

`oauth` is optional. `scopes` are requested at login; without them the scope of the server's 401 challenge is used,
then the `scopes_supported` of its metadata, then none. `client_id` names a client you registered by hand (a public
client, no secret) and skips dynamic registration. `redirect_uri` replaces the default
`http://localhost:47613/callback/<server>` (the path names the server; the same URL with the IPv4 loopback
literal in place of `localhost` is tried when the authorization server refuses `localhost`); it must be `http://` with `localhost`, the IPv4
loopback address or `[::1]`, an explicit port and no query, and is used exactly as configured. The `url` must be `https://` (plain `http://` is refused when the config is loaded, even for a loopback address) and have no query or fragment.

### Adding and logging in

```
mcp-lazy-gateway server add miro --url https://mcp.miro.com --auth oauth [--scope S]... [--client-id ID] [--description TEXT] [--prod]
mcp-lazy-gateway auth status [SERVER]
mcp-lazy-gateway auth login SERVER
mcp-lazy-gateway auth complete URL
mcp-lazy-gateway auth logout SERVER [--forget-client]
```

- `server add` writes an http server entry to servers.json (flock, validation by the gateway's own loader, atomic
  0600 write, a `server-add` audit record). It takes and prints no secrets, refuses an existing name and a `url`
  with userinfo or a query, and adds **no `allow` list**, so every tool of the server is allowed: add one by editing
  servers.json or with `policy deny` if you want less. After it, add the server to a profile or to `common`.
- `auth status` prints one line per OAuth server: `logged in` (issuer host, time left, whether a refresh token is
  stored), `expired` (refreshed on the next call), `login pending`, or `login required`. No network.
- `auth login` finds the server's authorization server (RFC 9728 protected resource metadata, then RFC 8414 or
  OpenID Connect metadata), registers a client (dynamic client registration, RFC 7591) and prints an authorization
  URL on its own line, after a separate line `auth host: <host>` written by the gateway. Check that host before you
  open the URL in a browser and approve. When the issuer or the token endpoint (where the code and the client
  credentials go) is on another host than the authorization endpoint, the gateway also prints `issuer host:` and
  `token host:` lines, and a `WARNING` line when the authorization and token endpoints are on different hosts:
  approve only if that is expected for this server.
- The browser then goes to the redirect address (`http://localhost:47613/callback/<server>?...`), which does not
  load: no listener runs, that is expected. Copy the full address from the address bar and give it to
  `auth complete` on stdin through a quoted heredoc, which is what the login text shows:
  `auth complete - <<'EOF'`, the address, `EOF`. The address is untrusted text (it can come from a chat); do not
  put it into single quotes or a shell word, where a quote in it would end the quoting. `auth complete URL` also
  works. The pasted address is never printed. An address whose path is another server's redirect path is refused
  before any request is made.
- `auth logout` deletes the tokens and the pending login of a server (and with `--forget-client` the client
  registration and the issuer pin) on this machine. The authorization server is **not** contacted.

Everything works from chat as well: with Claude Code over `/remote-control`, your browser is on another device; the
agent runs `auth login` (or just calls the server, see [In the gateway](#in-the-gateway)), you open the URL there,
approve, and paste the address back into the chat for the agent to pass to `auth complete`.

Suggested Claude Code rules, in the style of the ones above (reading the status is harmless; the others change
credentials or the server list and stay `ask`):

```json
{
  "permissions": {
    "allow": ["Bash(mcp-lazy-gateway auth status:*)"],
    "ask": [
      "Bash(mcp-lazy-gateway auth login:*)",
      "Bash(mcp-lazy-gateway auth complete:*)",
      "Bash(mcp-lazy-gateway auth logout:*)",
      "Bash(mcp-lazy-gateway server add:*)",
      "Bash(mcp-lazy-gateway * auth login *)",
      "Bash(mcp-lazy-gateway * auth complete *)",
      "Bash(mcp-lazy-gateway * auth logout *)",
      "Bash(mcp-lazy-gateway * server add *)"
    ]
  }
}
```

`common add` stays allowed in the rules above; `server add` is an `ask` verb, so a model cannot add a server
without a prompt.

### In the gateway

The gateway reads the same files as the commands above (give it the same `--state-dir`), so a login made with
`auth complete` is used by running gateways on their next call, with no restart.

- **Refresh.** Before every connect and every `mcp_call` the gateway makes sure the stored access token is usable.
  A refresh runs on a task of its own: a call that times out or is cancelled while its refresh waits for the
  authorization server does not abort it, so a rotated refresh token is never lost.
  It is refreshed ahead of its expiry (120 s plus up to 60 s of random jitter, and never more than half of the
  token's lifetime), under a lock shared by all gateway processes and the CLI, so that two processes do not refresh
  one rotating refresh token twice: the second one finds the token the first stored and uses it. The new token
  reaches connections that are already open; calls running on them are not touched. A refresh that fails
  temporarily (network, 5xx) keeps using a token that is still valid.
- **Login required.** When there are no tokens, the refresh token was rejected, or the access token expired
  without a refresh token, nothing is sent to the server. `mcp_call`, and `mcp_tools` naming one server, answer
  with an error of class `auth` that starts the login itself: the text has an `auth host:` line, the
  authorization URL and the exact `auth complete` command, and `_meta["mcp-lazy-gateway"].auth` has the same as
  fields (`state`, `reason`, `authHost`, `serverHost`, `authorizationUrl`, `expiresInS`, `completeCommand`,
  `loginCommand`; `completeCommand` is `... auth complete -`, the address goes in on stdin). The text also has
  the `issuer host:` / `token host:` / `WARNING` lines described above when they apply. Ask the user to open the
  URL and to paste back the address the browser ends on, then run `auth complete` with it through the quoted
  heredoc the text shows. A pending login with at least 3 minutes left is handed out again instead of starting a
  new one, so repeated calls show the same URL. The gateway never completes a login and never moves the issuer
  pin: when the authorization server differs from the pinned one, when the configured `url` is not the one the
  tokens belong to, or when discovery or registration fails, the reply has **no URL** and tells the operator to run
  `auth login` (which prints the `WARNING` for a changed issuer). `mcp_servers` and `mcp_tools` without `server`
  never start a login and never refresh a token: they read the stored files only and report that one is needed.
- **401 at connect.** The token is refreshed and the connection is tried once more. A second 401 is reported as
  "the server rejected a freshly refreshed token" (error class `auth`, no URL): check the account and
  `oauth.scopes`, then run `auth login`.
- **401 in the middle of a call.** The 401 normally answers the POST of the call, which the server then did not
  run (if a 401 ever came after a POST was accepted, the outcome is unknown); the gateway **never sends the call
  again** either way: it refreshes the token, marks the connection as stale (the next call reconnects) and returns an error
  of class `auth` saying the call was refused with 401 and not resent; the audit record of the call ends
  `auth-rejected`. Repeat the call only if it is safe. If the refresh fails with `invalid_grant`, the reply is the
  login-required one above.
- **401 on `tools/list`** (the tool list is asked for again with a token the server no longer accepts) is an
  `auth` error, not a transport failure: the token is refreshed, the connection is marked stale and the next call
  reconnects. Nothing is run by a `tools/list`.
- **403 `insufficient_scope`** is reported as an `auth` error. The client does not step up scopes: add the scope
  to `oauth.scopes` and log in again.
- Login-required replies, failed refreshes and 401/403 answers are **not** connect failures: they never count
  toward the circuit breaker.
- `mcp_servers` has an `auth` field per server: `null`, or `{"type": "oauth", "state": "logged-in" | "expired" |
  "login-required" | "login-pending", "reason", "expiresInS", "refreshToken", "authHost"}`, read from the files
  without any network access.

### Files

`<state dir>/oauth/<server>/` (directory 0700) holds `client.json` (the client registration and the issuer pin),
`pending.json` (the login in progress: the PKCE verifier and `state`, single use, 10 minutes), `tokens.json` and
an empty `lock` file used with `flock`. Every file is mode 0600 and written atomically; a file found with group or
other permissions is fixed back to 0600. The CLI and the gateway must use the same `--state-dir`. These files are
the only copy of the tokens. The protection is the file mode and the scrubbing, not a permission rule; if you want
the model's Read tool kept away from them, `"deny": ["Read(~/.local/state/mcp-lazy-gateway/oauth/**)"]` does it,
but such a rule also blocks `Bash` reads of those paths and does not stop a command that does not name them. No
deny rule is required.

### Rules the client enforces

- **https only** for the MCP url, the metadata, the authorization, token and registration endpoints. IP literals that
  are not public unicast addresses are refused for the metadata and endpoints: loopback, private, link-local,
  unspecified, the "this network" block `0/8`, CGNAT, IETF protocol assignments `192.0.0/24`, benchmarking
  `198.18/15`, reserved `240/4` (with the broadcast address),
  multicast, unique local, site-local `fec0::/10`, and the IPv6 forms that embed an IPv4 address (mapped,
  compatible, NAT64 `64:ff9b::/96` and 6to4 `2002::/16`, judged by the address inside; `64:ff9b:1::/48` is
  refused). DNS names are **not** resolved or checked (see Known limits).
- **URLs from a server are plain ASCII.** An endpoint, issuer, `resource` or `authorization_servers` entry with a
  space, control character, non-ASCII character or backslash is refused, and the stored and shown form of an
  endpoint is the parsed URL, so no text of an authorization server can add a line to what the gateway writes.
- **Tokens and secrets are at least 16 characters.** A token response with a shorter access or refresh token, and
  a registration with a shorter client secret, is refused. The tokens in use are registered with the scrubber
  again on every refresh check, so other secrets cannot push them out of it.
- **Text from a server is quoted.** What an authorization server or an MCP server says (`error`,
  `error_description`, `scope`, an unparsable URL) is cut to printable ASCII and shown as
  `the authorization server said: "..."`; it is never put into a line of its own.
- **The resource must match.** The protected resource metadata must name the configured url as its `resource`
  (RFC 9728 3.3): same scheme, host, port, path (one trailing `/` ignored) and query. A resource that is only a
  prefix, or a different one, is refused. The `resource` sent in the requests (RFC 8707) is the metadata's string.
- **PKCE S256 is required**; an authorization server that does not offer it is refused. The `state` is checked, and
  so is `iss` (RFC 9207): required when the server says it sends it, and checked whenever it is present.
- **The issuer is pinned** by the first completed login. A login that finds another issuer is only possible with
  `auth login` (it prints a `WARNING` and completing it moves the pin); nothing else ever changes the pin. Tokens
  are never sent to a url other than the one they were issued for.
- **Single use.** A pending login is deleted the moment `auth complete` matches its `state`, whatever follows, and
  a login that nobody completes expires after 10 minutes. Starting a new login replaces the pending one.
- A token endpoint error shows only the `error` and a truncated, scrubbed `error_description` (quoted as above);
  response bodies go nowhere else.
- **The redirect path names the server.** The default redirect is `http://localhost:47613/callback/<server>`, and
  `auth complete` refuses an address whose scheme, host, port or path is not the redirect of the pending login it
  matched by `state`, before any token request. A code that the browser got for another server's login (a mix-up
  of two logins, or a pasted address from a different authorization server) cannot be redeemed against this one.
- **"no OAuth discovery"** means the server answered 401 but publishes no OAuth metadata at all (the claude.ai
  connector for Docs is one): it does not support MCP OAuth, keep a direct connection for it.
- Token client authentication follows what the authorization server offers: `none` if listed, else
  `client_secret_post`, else `client_secret_basic`. A static `client_id` is always a public client.

## The four tools

| tool | arguments | what it does |
| --- | --- | --- |
| `mcp_servers` | none | The children of the active profile: name, description, PROD flag, `auth` (`null`, or the OAuth state of the server), state (`connected`, `error: ...`, `not yet connected`) and the child's own instructions (capped); plus `profile`, `selectedBy` and `matchedProject`. Never connects. |
| `mcp_tools` | `server?`, `names?`, `query?`, `refresh?` | Tool names and short descriptions of the tools the policy allows, plus a count of hidden ones. Full schemas (`inputSchema`, `outputSchema`, `annotations` unmodified) only for tools listed in `names` (no cap on the number). `query`: words that must all appear in name or description. Without `server`, children whose tool list is not cached yet are reported as "not checked"; `refresh=true` connects to all of them in parallel (about 10 s each, partial results), re-reads the lists and does not bypass an open circuit breaker. Same-named tools on several servers are shown as one row listing the servers. Paginated child lists are followed. |
| `mcp_call` | `server`, `tool`, `args?` | Runs a tool. Policy is checked first, arguments are validated against the child's `inputSchema` (a JSON Schema subset, no `$ref`; a schema that cannot be used is skipped and the label says so), then the call is sent. |
| `mcp_log` | `kind?`, `server?`, `lines?`, `query?`, `since?` | Read-only view of the profile log or the audit feed, see [mcp_log](#mcp_log). |

The tool descriptions and server instructions are fixed text. Nothing a child says is put into them.

## Claude Code setup

Register the gateway once, at user scope, without a profile:

```
claude mcp add --scope user mcp-lazy-gateway -- mcp-lazy-gateway
```

Claude Code starts the gateway in the project directory, so each project gets the profile whose `projects`
contain it (see [Profiles](#profiles)), and every other directory gets the `common` servers. To force a profile,
pass `--profile NAME` in the registration (for example a project-scope registration). The gateway connects to
nothing at startup, so adding it costs no time.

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
- Every gateway error carries the server name and description. Errors are of three classes: `gateway` (refused or
  failed before anything was sent: policy, validation, queue, header command, unknown server or tool),
  `transport` (connect failed, or the call was sent and the transport failed) and `auth` (an OAuth server needs a
  login, its token could not be refreshed, or it answered 401 or 403; see [In the gateway](#in-the-gateway)). An
  `auth` error that needs a login also has `_meta["mcp-lazy-gateway"].auth` with the authorization URL.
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
- A 401 (or 403 `insufficient_scope`) from an OAuth server in answer to the call itself: the call is **not
  resent** either. The reply is an `auth` error and the audit outcome is `auth-rejected`.
- `timeout_s` expiry: `timed out after Ns ... the call may still be running on the child; do not blindly retry`.
- When the client cancels, the timeout expires, or stdin closes, the gateway sends `notifications/cancelled` to
  the child and writes a `cancelled`, `timeout` or `aborted` audit record.
- The HTTP client has a connect timeout but no total request timeout, and HTTP retries are disabled.

## Secrets

Parity with a direct MCP connection: a client that talks to a child directly does not show the model the
headers it sends, and neither does the gateway.

- OAuth access and refresh tokens, a registered `client_secret` and the authorization code of a pasted address are
  scrubbed like the values below, and are never printed by the `auth` commands. The authorization URL is shown on
  purpose: its `client_id`, `state` and `code_challenge` are not secrets.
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
- A change of `url`, `headers`, `command`, `args`, `env`, `auth` or `oauth` starts a new connection generation (connection, tool
  cache and header cache are dropped). A policy-only change keeps the connection.
- An invalid file, or one without the active profile, is rejected: the old config stays in force and the error is
  reported to the model and logged.
- Every applied reload is written to the audit file with the old and new config hashes. A rejected file is
  audited once per distinct file content; repeated checks of the same broken file are not audited again.

## Audit log

Every gateway process writes `audit-<utc-start>-<pid>.jsonl` in `~/.local/state/mcp-lazy-gateway/` (override with
`--state-dir` or `XDG_STATE_HOME`; the directory is created 0700, the file 0600 with O_EXCL). One JSON line per
record, one `write` per line, hash-linked: each record carries the SHA-256 of the previous line. The first record
is `genesis` (profile, config hash, version, pid, and how the profile was selected: `selected_by`,
`matched_project`). Other records:

- `reload`: applied or rejected, old and new config hash.
- `call-started`: written **before** the call is sent.
- `call-finished`: outcome `ok`, `child-error`, `transport-unknown`, `timeout`, `cancelled`, `aborted`,
  `auth-rejected` (an OAuth server answered the call with 401, nothing was resent) or `not-sent`, and the duration.
- `policy-deny`.
- `policy-edit`: written by the [policy command](#the-policy-command) to a file of its own, whose genesis has
  `"source": "cli"` and `profile: null`.
- `profile-edit`: written the same way by the [profile and common commands](#the-profile-and-common-commands).
- `login-start`, `login-complete`, `logout` and `server-add`: written by the [auth and server add commands](#oauth-servers)
  to files of their own (`"source": "cli"`), and `login-start` / `refresh-failure` by a gateway. They never carry
  tokens, codes, verifiers, states or client secrets.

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
  names the profile, plus the files of the `policy` command) as one feed ordered by time. The newest 200 files of the profile and at most 32 MiB in total
  are read per call. Fields such as `detail` or `error` may quote error text of a child or transport: untrusted.
- `server` keeps entries about one server, `query` is a case-insensitive substring, `since` an RFC 3339
  timestamp, `lines` (1 to 1000) the last N entries after filtering. Known secrets are scrubbed before filtering
  and before text is cut.

Connection and header-command errors end with `see mcp_log(server="<name>")`.

## import-claude

```
mcp-lazy-gateway [--config <servers.json>] import-claude --claude-config ~/.claude.json --project <dir> --server <name>... [--as <name>] [--profile <profile>] [--force]
```

Reads three places, in increasing precedence: top-level `mcpServers` of the Claude config (user scope),
`<project>/.mcp.json` if present (project scope), and `projects.<project dir>.mcpServers` of the Claude config
(local scope). It copies the url and static headers of `type: http` / `streamable-http` entries into the
`servers` section of `~/.config/mcp-lazy-gateway/servers.json` (or the file given with `--config` before the subcommand; created 0600 if missing).

- New servers get **`allow: ["*"]`**: every tool is usable at once; narrow it with `policy deny` if needed. Set
  `prod: true` by hand to label a production server.
- `--as <name>` stores the server under another name (only with exactly one `--server`), for example to keep
  `sessions` of two projects apart as `sessions-work` and `sessions-home`.
- `--profile <profile>` creates that profile or extends it: the imported servers are added to its `servers` and
  the canonical `--project` path to its `projects`, so a gateway started in that project selects it.
- stdio and SSE entries are refused, and so is any url or header value containing an unexpanded `${VAR}`: move
  those by hand.
- An existing name is refused unless `--force`, which replaces url and headers and keeps everything else.
- Other content of the file is kept, but the file is **rewritten as pretty JSON with sorted keys**. The result is
  validated with the gateway's own loader and written through a 0600 temp file and rename.
- The output names servers and hosts only, never values. A url with userinfo is never quoted in an error.

## Upgrading from 0.1.0-rc3

- **A prod server without `allow` flips from deny-all to allow-all.** Before, a missing `allow` on a `prod: true`
  server allowed nothing; now it allows every tool, as for any server. Add `deny` globs (`policy deny`) or an
  explicit `allow` list to such servers **before** upgrading.
- Glob entries in `allow` of prod servers are accepted now; the `prod allow entry ... is not among the tools`
  warning and `import-claude --prod` are gone.
- `--profile` is no longer required when profiles exist: without it the profile is chosen by the working
  directory, or none (only `common`). A gateway registered with `--profile` behaves as before.
- Older binaries reject the new fields (`common`, `projects`): unknown keys are errors. After upgrading, restart
  **all** Claude Code sessions, so that no old gateway process keeps reading (and rejecting) the new file.

## Known limits

- **Legacy SSE is not supported**: the SDK used (rmcp) has no SSE client.
- OAuth is for http servers (`"auth": "oauth"`); the other servers use static headers or header commands. Limits of
  the OAuth client: no token revocation on `auth logout` (the tokens are only deleted locally); no step-up of
  scopes (a 403 `insufficient_scope` means: edit `oauth.scopes` and log in again); no Client ID Metadata
  Documents; a static `client_id` is a public client only; tokens are plain files (mode 0600), with no keychain.
- After an HTTP 404 that makes the SDK transparently re-initialize a session, the gateway cannot see it: the
  cached tool list and child instructions refresh only on `list_changed`, `refresh=true` or a reconnect.
- Progress notifications of a child are forwarded as they arrive; their order is not guaranteed.
- Argument validation is a JSON Schema subset and never resolves `$ref`.
- stdio children see only the baseline environment `PATH`, `HOME`, `LANG`, `LC_ALL`, `TMPDIR`, `USER`, `LOGNAME`
  plus the configured `env`.
- Windows is not supported.
- OAuth endpoint hosts that are DNS names are not resolved or checked: a name that resolves to an internal address
  is accepted, because the gateway makes no DNS lookup of its own before connecting. Only IP literals are judged.

## Threat model

Defended against:

1. A model steered by a child server's output (prompt injection): the policy is outside the model's reach, child
   text is labelled untrusted with a nonce, schemas and notifications from children are not trusted, and the model
   cannot edit the config if you install the permission rule above.
2. Leakage of the config's secrets to the model, through gateway-written text.
3. A call executed twice: a sent call is never resent.
4. Mix-ups between servers or tenants: policy and slots are per server name of the active profile, and every
   result and error names its server.

5. A forged or mixed-up OAuth login: see [OAuth servers](#oauth-servers) (the operator sees the authorization host
   before opening the URL; the code in the pasted address is useless without the PKCE verifier, which never leaves
   `pending.json`; the agent sees the code once and it is single use).

6. Text that tries to pass as the gateway's: what an authorization server or an MCP server says is cut to
   printable ASCII, quoted and prefixed, and every URL it names must be plain ASCII, so it cannot add lines such as
   `auth host:` or a different command to a login text.

Residual risk, not defended: **login CSRF through the agent's context.** The authorization URL is shown to the
agent (it is not a secret) and the agent hands the pasted address to `auth complete`. A model steered by
injected text could ask you to open a URL of its choosing, or paste an address that completes a login started with
someone else's account at the same authorization server, so that the server is later used under that account. The
`auth host:` / `issuer host:` / `token host:` lines, the pinned issuer, the PKCE verifier and the `state` of the
pending login limit what such an address can do (it must belong to a login this gateway started, once, within 10
minutes), but they do not tell you whose account you approve. Open the URL only when you started the login, and
check the account name the authorization server shows before you approve.

Not defended: a local attacker on your machine, or anyone who can read your config or state directory. The checks
on file ownership and mode are cheap hygiene, not a boundary. A child server you allow is trusted to do what its
tools do; the gateway limits which tools run, not what they do.

## Releasing

For maintainers. The version in `Cargo.toml` is the plain `X.Y.Z` (currently `0.4.0`). Tags:

- `vX.Y.Z-rcN` (for example `v0.1.0-rc1`): builds the binaries and creates a GitHub **pre-release**.
- `vX.Y.Z`: the same, then publishes to crates.io.

`.github/workflows/release.yml` fails at once if the tag does not match `Cargo.toml` (tag without `-rcN` must equal
the Cargo version; rc tags do not change the Cargo version). It runs on GitHub-hosted runners only and builds
`linux-x86_64` and `linux-aarch64` (static musl, rustls, via zig) and `macos-aarch64`, checks that Linux binaries
are static and that the dependency tree has no OpenSSL or native-tls, and attaches `.tar.gz`, `.sha256` files and a
`SHA256SUMS` to the release.

Release notes come from the matching section of [CHANGELOG.md](CHANGELOG.md); a final tag fails if it has none.

The publish job runs only for final tags and uses the GitHub environment **`crates-io`**. The repository owner creates that environment, adds required reviewers (manual approval of each publish).
Authentication uses crates.io Trusted Publishing (OIDC, workflow `release.yml`, environment `crates-io`); no
token is stored as a secret. `cargo publish --dry-run --locked`
runs in the CI gate.

## License

MIT, see `LICENSE`.
