# mcpguard: design and contracts

A prototype proxy between AI agents and one MCP server. It answers one
question competitors leave open: can a session that has already read private
data and untrusted content be stopped from sending anything out? Everything
else (identity, tool allowlist, audit, kill switch) is there because the rule
needs it, kept as small as possible.

```
agent ──bearer token──▶ mcpguard serve ──mesh (mTLS)──▶ upstream MCP server
                           │    │
                           │    └─ Consul KV: kill-switch flags (watched)
                           └─ SQLite: audit log ──▶ mcpguard report
```

## 1. What happens to one request

MCP is spoken as Streamable HTTP: JSON-RPC 2.0 messages in `POST /mcp`, with a
reply that is either `application/json` or `text/event-stream`. `mcpguard` is
a reverse proxy that reads the JSON-RPC envelope. It uses no MCP SDK (L7).

For every request to `/mcp` (POST, GET, DELETE):

1. **Identity.** `Authorization: Bearer <token>` is looked up in the policy
   file. Unknown or missing token: HTTP 401 `{"error": ...}`.
2. **Kill switch.** If kill-switch state has never been read: HTTP 503. If the
   user or the upstream is disabled: HTTP 403 `{"error": ...}`. A refused
   `tools/call` is audited with verdict `deny_disabled`.
3. **Envelope** (POST only). The body must be one JSON-RPC object. A JSON
   array (batch) or invalid JSON: HTTP 400.
4. **Policy** (`tools/call` only). `policy` decides `allow`, `deny_tool` or
   `deny_flow` (section 2). A denial is answered by the guard itself, never
   forwarded: HTTP 200, `application/json`,
   `{"jsonrpc":"2.0","id":<same id>,"result":{"content":[{"type":"text","text":"blocked by mcpguard: <reason>"}],"isError":true}}`.
5. **Forward.** The caller's `Authorization` header is replaced with the
   upstream credential. All other headers (notably `Mcp-Session-Id`,
   `MCP-Protocol-Version`, `Accept`, `Last-Event-ID`) pass through both ways.
6. **Reply.**
   - `tools/list`: tools the caller's role may not call are removed from
     `result.tools` before the reply is returned.
   - `tools/call`: the result size is recorded; if the result is not an error
     (`isError` absent or false, and no JSON-RPC `error`), the tool's tags are
     added to the user's session.
   - Everything else: passed through untouched, streamed.
   - Both reply encodings must work for `tools/list` and `tools/call`. For an
     SSE reply to these two methods the guard may buffer the whole reply
     before answering (`ponytail:` progress notifications of long tool calls
     arrive late; stream-rewrite when a real tool needs them).
7. **Audit.** Every `tools/call` writes one row (section 4), whatever the
   verdict.

## 2. Policy

### File format (`policy.yaml`)

```yaml
window: 8h            # how long a user's session keeps a tag after it was last added
users:
  - name: alice
    token: tok_alice_dev      # test value; ponytail: plain tokens in a file, hashed or OIDC later
    role: admin
  - name: bob
    token: tok_bob_dev
    role: support
roles:
  admin:
    tools: ["*"]              # every declared tool
  support:
    tools: [ping, crm_read, web_fetch, email_send]
tools:                        # a tool not declared here cannot be called by anyone
  ping:       {tags: []}
  crm_read:   {tags: [private]}
  crm_delete: {tags: [private]}
  web_fetch:  {tags: [untrusted]}
  email_send: {tags: [external]}
```

Validation (all are errors, F6, E8): unknown YAML keys; a tag other than
`private`, `untrusted`, `external`; a user whose role is not defined; a role
listing a tool that is not declared; duplicate user names or tokens; empty
token; `window` missing or not a positive duration.

### Decision

- **`deny_tool`**: the tool is not declared, or the caller's role does not
  list it (and does not list `*`).
- **`deny_flow`**: the tool carries the tag `external`, and the user's session
  currently holds both `private` and `untrusted`. Only tags already held
  count; the tool's own other tags do not.
- **`allow`**: otherwise.

A session is keyed by **user name**, not by `Mcp-Session-Id` (a reconnect must
not reset it). A tag is held from the moment a call carrying it succeeds until
`window` after the last such call.

`internal/policy` is pure (no I/O, no clock, no locks): the current time is
passed in as `float64` Unix seconds, session state is a plain value the caller
owns and locks. Its exported API is the policy session's to design within this
shape:

- parse and validate a policy from an `io.Reader`;
- look up a user by token;
- say whether a role may call a tool (also used to filter `tools/list`);
- decide one call given role, tool, the session's held tags and now, returning
  a verdict and a human-readable reason;
- add a tool's tags to a session at a given time.

Verdicts are typed strings (N8): `allow`, `deny_tool`, `deny_flow`. The guard
adds `deny_disabled` for the kill switch.

## 3. Kill switch (Consul KV)

Consul's HTTP API is called with `net/http`; no client library (L7).

- Keys, presence means disabled, the value is ignored:
  - `mcpguard/disabled/user/<name>`
  - `mcpguard/disabled/upstream`
- The guard watches the prefix with one blocking query loop:
  `GET <consul>/v1/kv/mcpguard/disabled/?recurse=true&index=<last>&wait=30s`.
  HTTP 404 means "no keys": nothing is disabled. The new index comes from the
  `X-Consul-Index` response header.
- State is replaced as a whole after each successful read, so a flip takes
  effect on the next request.
- Until the first successful read the guard answers 503 (P4). After that, if
  Consul becomes unreachable, the last known state stays in force and the
  error is logged once per failure streak, with a short back-off between
  retries.
- One goroutine, started by `serve`, stopped by its context (G1, G3).

Operator commands (documented in `deploy/`):
`consul kv put mcpguard/disabled/user/bob 1` and
`consul kv delete mcpguard/disabled/user/bob`.

## 4. Audit log (SQLite)

```sql
CREATE TABLE IF NOT EXISTS calls (
  id           TEXT PRIMARY KEY,   -- call_<random hex>
  ts           REAL    NOT NULL,   -- Unix seconds
  user         TEXT    NOT NULL,
  role         TEXT    NOT NULL,
  tool         TEXT    NOT NULL,
  args         TEXT    NOT NULL,   -- the call's arguments, JSON, as sent
  verdict      TEXT    NOT NULL,   -- allow | deny_tool | deny_flow | deny_disabled
  reason       TEXT    NOT NULL,   -- empty for allow
  result_bytes INTEGER NOT NULL,   -- size of the JSON-RPC result, 0 when not forwarded
  is_error     INTEGER NOT NULL,   -- 1 when the upstream result was an error
  duration_ms  INTEGER NOT NULL    -- upstream round trip, 0 when not forwarded
);
```

`ponytail:` arguments are stored unredacted; add redaction before real data
flows through.

`mcpguard report` prints a plain-language summary for a period: per user the
number of calls, which tools, how much data came back, and every refused call
with its reason. Plain text to stdout, no HTML.

## 5. The binary

One binary, three subcommands. Flags with environment fallbacks (F9):

```
mcpguard serve
  --listen          MCPGUARD_LISTEN          default 127.0.0.1:8080
  --upstream        MCPGUARD_UPSTREAM        URL of the upstream MCP endpoint, e.g. http://127.0.0.1:9101/mcp (required)
  --upstream-token  MCPGUARD_UPSTREAM_TOKEN  bearer credential sent upstream; empty sends none
  --policy          MCPGUARD_POLICY          default policy.yaml
  --db              MCPGUARD_DB              default audit.db
  --consul          MCPGUARD_CONSUL          Consul HTTP address, e.g. http://127.0.0.1:8500 (required)

mcpguard mock
  --listen          MCPGUARD_MOCK_LISTEN     default 127.0.0.1:9001
  --token           MCPGUARD_MOCK_TOKEN      bearer token the mock requires; empty requires none
  --sse                                      answer POSTs with text/event-stream instead of application/json

mcpguard report
  --db              MCPGUARD_DB              default audit.db
  --since                                    default 168h
```

## 6. Mock upstream (`internal/mock`)

A fake MCP server over Streamable HTTP at `/mcp`, stateless, enough for the
guard and for a plain `curl`:

- `initialize` (returns a protocol version, capabilities with `tools`, server
  info, and an `Mcp-Session-Id` header), `notifications/initialized` (HTTP
  202), `ping`, `tools/list`, `tools/call`; any other method gets a JSON-RPC
  "method not found" error.
- Tools: `ping`, `crm_read`, `crm_delete`, `web_fetch`, `email_send`, and
  `debug_dump` (deliberately absent from `policy.yaml`, to prove
  deny-by-default). Each returns a canned text result that echoes its
  arguments. A tool call with the argument `"fail": true` returns a result
  with `isError: true`.
- Replies as `application/json`, or as `text/event-stream` (one `message`
  event) when built with SSE on.
- When a token is configured, requests without that bearer token get 401. It
  records the `Authorization` header of the last request so a test can check
  what the guard sent.
- Exposed as an `http.Handler` constructor so tests can wrap it in
  `httptest.NewServer`.

## 7. Service mesh (`deploy/`)

Docker Compose, for the demo only (tests never need Docker, T1):

- **consul**: one server in dev mode, Connect enabled, intentions deny by
  default.
- **upstream**: `mcpguard mock`, listening on loopback only, with an Envoy
  sidecar. Nothing can reach it except through the mesh.
- **guard**: `mcpguard serve`, with an Envoy sidecar that exposes the upstream
  on a loopback port; `--upstream` points at that port. Port 8080 is published
  to the host.
- **rogue**: a service with its own sidecar and no intention. It tries to
  reach the upstream through the mesh and is refused. This is the proof that
  the guard cannot be bypassed.
- One intention: `guard → upstream` allow.
- `demo.sh` walks the story with `curl`: tool list differs per user; an
  allowed call; a denied tool; private read then untrusted read then external
  send is blocked while any two pass; `consul kv put` disables a user and the
  next call fails; the rogue service is refused; `mcpguard report` shows it
  all.

## 8. Deliberately not built

Dashboard, SSO, approval step, PII scanning, several upstreams, stdio
servers, multi-instance session state, hot reload of the policy file. Add each
when a pilot user asks.

## 9. Build and release

The repository is `mindthread-tech/mcpguard` on GitHub, private. The setup
follows `mindthread-factory`.

- **CI** (`.github/workflows/ci.yml`): the K checks of `STYLE.md` on every pull
  request and every push to `main`.
- **Binaries** are named `dist/mcpguard-<os>-<arch>` and built with
  `CGO_ENABLED=0` for `darwin/arm64`, `darwin/amd64`, `linux/arm64`,
  `linux/amd64`.
- **Image**: the root `Dockerfile` is `FROM scratch` and copies
  `dist/mcpguard-linux-<arch>`, so the binary is built first, outside the
  image, and building the image pulls nothing. The entrypoint is `/mcpguard`,
  so a container command starts with the subcommand (`serve`, `mock`). The
  image holds no shell, no policy and no data: the policy file is mounted at
  `/etc/mcpguard/policy.yaml` and the audit database lives in a volume at
  `/data`.
- **Release** (`.github/workflows/release.yml`): a `v*` tag whose commit is on
  `main` publishes a GitHub Release with the four binaries and
  `checksums.txt`, and the image for `linux/amd64` and `linux/arm64`. The
  image goes to `ghcr.io/mindthread-tech/mcpguard:<tag>` and is also attached
  to the release as `mcpguard-image-linux-<arch>.tar.gz` (`docker load` reads
  it), for machines where `docker pull` does not work.
