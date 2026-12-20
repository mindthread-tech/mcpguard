# Go style guide for mcpguard

Taken from the Mindthread Factory style guide (`mindthread-factory/STYLE.md`)
and adapted to this repository. Rule numbers match the original so review
comments mean the same in both places. Where a factory rule had no meaning
here it says "not used here" instead of being renumbered.

Opinionated, internal, mandatory. When this guide and your habit disagree, the
guide wins. When this guide and `gofmt` or `go vet` disagree, the tool wins and
the guide gets fixed.

Every rule has a number. Cite it in review comments ("violates E3").

## P. Principles

- **P1. Simplicity.** The best code is the code not written. Solve today's
  problem with the smallest working change. No abstractions for one caller, no
  configuration for a value that never changes, no scaffolding for later.
- **P2. Readability over cleverness.** Code is read at 3am by someone who did
  not write it. If a line needs a comment to be understood, rewrite the line.
- **P3. Boring is correct.** Standard library first, then an already-present
  dependency, then a new dependency only with a one-line justification in the
  summary. Pure-Go dependencies only: the binary must build with
  `CGO_ENABLED=0`.
- **P4. The guard never guesses.** Nothing is dropped silently. A call is
  either forwarded, or refused with a reason the caller can read, and either
  way it is in the audit log. Unknown state (no policy, no kill-switch state)
  means refuse, not allow.
- **P5. Deletion over addition.** A change that removes code needs less review
  than one that adds it.

## L. Project layout

```
cmd/mcpguard/      main.go only: flags, env, wiring, subcommand dispatch
internal/policy/   the rules: parse and validate the policy file, decide one call. Pure. No I/O.
internal/guard/    the proxy: identity, kill switch, JSON-RPC inspection, forwarding, audit store, report
internal/mock/     a fake upstream MCP server for tests and the demo
deploy/            Consul and the Envoy service mesh: compose file, service definitions, intentions, demo
policy.yaml        sample policy used by tests and the demo
```

- **L1. One module, one binary.** Module `mindthread.at/mcpguard`. The single
  binary `mcpguard` has subcommands `serve`, `mock`, `report`. Images copy one
  file.
- **L2. `cmd/` is glue.** `main` parses flags and env, builds the dependencies,
  calls into `internal/`, and exits. No business logic in `main`. `main` is the
  only place allowed to call `os.Exit` or `log.Fatal`.
- **L3. Everything else is `internal/`.** Nothing in this repository is a
  library for others.
- **L4. Few, large packages.** Add a package only when it has a clear one-word
  purpose and no import of the package that would call it. `policy` must not
  import `guard` or `mock`; `mock` must not import `guard` or `policy`. If you
  cannot say what a package provides in one sentence, it is not a package, it
  is a folder.
- **L5. Name packages for what they provide, not what they contain.** `policy`,
  `guard`, `mock`. Never `util`, `common`, `helpers`, `models`, `types`.
- **L6. Files group by topic, not by kind.** `store.go`, `killswitch.go`,
  `proxy.go`, `report.go`. Not `types.go`, `interfaces.go`, `constants.go`.
- **L7. Dependencies, exhaustively.** `gopkg.in/yaml.v3` (policy file),
  `modernc.org/sqlite` (pure-Go SQLite for the audit log). MCP and Consul are
  spoken over plain `net/http` and `encoding/json`; no MCP SDK and no Consul
  client library. Adding a third dependency requires the justification from P3.

## N. Naming and identifiers

- **N1. Length follows distance.** Short names for short scopes (`i`, `u`,
  `r`), descriptive names for package-level and exported identifiers. A name
  used 30 lines from its declaration must say what it is.
- **N2. No stutter.** `policy.Parse`, not `policy.ParsePolicy`. `guard.Store`,
  not `guard.GuardStore`.
- **N3. Receivers are one or two letters** and the same on every method of the
  type: `func (s *Store)`, `func (g *Guard)`. Never `this` or `self`.
- **N4. Prefer `MixedCaps`.** No underscores in Go identifiers. Snake case
  lives only in JSON tags, SQL columns, and YAML keys.
- **N5. Booleans read as predicates:** `disabled`, `isErr`. Functions returning
  a boolean are named for the question: `allowed`, `expired`.
- **N6. Errors are `err`.** Sentinel errors are `ErrNotFound`. Custom error
  types are `PolicyError`.
- **N7. Interfaces name the behaviour.** One method, `-er` suffix. Define an
  interface only when there is a second implementation or a test needs one
  (A4).
- **N8. Constants and enums are typed strings** when they cross the wire:
  `type Verdict string` with `const VerdictAllow Verdict = "allow"`. The JSON
  and SQL value is the string itself, no iota.

## C. Comments

- **C1. Every exported identifier has a doc comment** that starts with its
  name and says what it does, not how.
- **C2. Package comment in one file only,** the one named after the package or
  `doc.go`. It states what the package provides and its one invariant.
- **C3. Comments explain why, never what.** Delete a comment that paraphrases
  the next line.
- **C4. Known shortcuts carry a `ponytail:` comment** naming the ceiling and
  the upgrade path: `// ponytail: session tags live in memory; Consul KV when
  there is a second guard instance`. These are grep-able debt markers.
- **C5. No TODO without an owner or an issue.** `// TODO(hamlet): ...`.

## F. Fundamentals and constructs used in this project

- **F1. Structs for what we define, maps for what others define.** The policy
  file, audit rows and JSON-RPC envelopes are typed structs. Tool arguments and
  tool results belong to the upstream server and stay `map[string]any` or
  `json.RawMessage`. Do not model what the upstream decides.
- **F2. Zero values are valid** where that is safe. A `Store{}` without a
  database is a bug, so it has a constructor `Open`. Safety settings are the
  exception (P4): a missing policy or an unreachable kill switch refuses calls.
- **F3. Timestamps on rows are `float64` Unix seconds.** One `now()` produces
  them. Anything that is a length of time is a `time.Duration`; YAML strings
  like `8h` are parsed once, when the policy is parsed.
- **F4.** Not used here.
- **F5. JSON.** `encoding/json` with explicit tags. Unknown fields are ignored
  on input. A JSON-RPC message we forward is forwarded as the bytes we
  received unless we must rewrite it (filtering `tools/list`).
- **F6. YAML** is parsed with `yaml.v3` into the `Policy` struct. Unknown keys
  in the policy file are an error: a typo in a security policy must not be
  ignored.
- **F7. SQL is plain strings next to the code that runs them.** No ORM, no
  query builder. The schema is a single `CREATE TABLE IF NOT EXISTS` script at
  the top of `store.go`; changing it later is an `ALTER` line, never an edit of
  the original.
- **F8. HTTP.** `net/http` only. Routes use Go 1.22 method patterns
  (`mux.HandleFunc("POST /mcp", ...)`). Forwarding uses
  `net/http/httputil.ReverseProxy` or a plain `http.Client`.
- **F9. Config comes from flags with env fallbacks,** parsed in `main`, passed
  as a `Config` struct. Nothing under `internal/` reads `os.Getenv`.
- **F10, F11.** Not used here.
- **F12. IDs are prefixed random hex:** `call_`. Generated by one
  `newID(prefix)`.
- **F13. No `init()`.** No package-level mutable state.
- **F14. No reflection, no generics for one use, no `unsafe`.**

## A. API design

- **A1. Design for the default use case.** The common call must be the short
  call. `Open(path)` not `Open(path, Options{})`.
- **A2. No boolean parameters.** Use a typed constant or two functions.
- **A3. Take the narrowest type, return the concrete type.** Accept
  `io.Reader`, not `*os.File`; return `*Store`, not an interface.
- **A4. Interfaces live with the consumer,** are small, and exist because two
  implementations exist. Do not export an interface so that a test can mock
  it; test through the real thing with `httptest` and a temp SQLite file.
- **A5. Context first, error last.** Any function that does I/O or can block
  takes `ctx context.Context` first and returns `error` last.
- **A6. Nil is not a valid argument** unless documented.
- **A7. Functions are either commands or queries.** Not both.
- **A8. Our own HTTP errors are JSON objects,** `{"error": "<message for a
  human>"}`, with 400 for bad input, 401 for bad credentials, 403 for a
  disabled user or upstream, 503 for unknown kill-switch state. A tool call
  refused by policy is not an HTTP error: it is a normal JSON-RPC result with
  `isError: true`, so the agent can read why.
- **A9.** Not used here.
- **A10. Secrets never cross the proxy in the wrong direction.** The caller's
  token is never forwarded upstream. The upstream credential is never sent to
  a caller, never logged and never written to the audit log.

## E. Error handling

- **E1. Errors are values. Handle them once.** Either log an error or return
  it, never both. Logging is for the top of the call chain (the HTTP handler,
  the kill-switch watcher, `main`).
- **E2. Wrap with context, in `%w`:** `fmt.Errorf("parse policy: %w", err)`.
  Lower-case, no trailing punctuation, names the operation.
- **E3. Never discard an error silently.** `_ = f.Close()` must have a comment
  saying why the error does not matter.
- **E4. Sentinel errors for branching, types for data.**
- **E5. Panics are bugs.** No `panic` outside `main` startup, no `recover`.
- **E6. A refused call is data, not an error.** A policy denial is a verdict
  that is audited and returned to the caller. An `error` return means *we*
  could not do our job.
- **E7. Validate at the boundary, trust inside.** The policy file, bearer
  tokens and JSON-RPC bodies are checked once at the edge.
- **E8. Error messages are for operators.** Say what was expected and what was
  found: `policy: role support lists tool crm_export, which is not declared`.

## G. Concurrency

- **G1. Do not add concurrency you were not asked for.** The one goroutine
  this project needs is the kill-switch watcher. The HTTP server brings its
  own.
- **G2. One lock, held briefly.** Session tags and kill-switch state are
  guarded by a `sync.Mutex`. Lock in the public entry points, never in
  helpers, and never while blocking on I/O to the outside world.
- **G3. Never start a goroutine without knowing how it stops.** Every
  goroutine takes a `context.Context` and returns when it is cancelled.
- **G4. Channels for handoff, mutexes for state.**
- **G5. Leave concurrency to the caller.**
- **G6. Timeouts everywhere a peer can be slow.** HTTP clients have a
  `Timeout` or a context. Consul long polls have a bound.
- **G7. No data races, verified.** `go test -race ./...` must pass.

## T. Testing

- **T1. `go test ./...` with no services, no network, no tokens.** Tests use
  `t.TempDir()` for SQLite files, `httptest.NewServer` for the upstream and for
  a fake Consul KV endpoint. Docker is for `deploy/` only, never for tests.
- **T2. One end-to-end test drives calls through the whole guard**
  (`internal/guard/guard_test.go`). It is the specification: filtered tool
  list, allowed call, denied tool, the three-tag session rule, the kill
  switch, credentials, audit rows, report. New behaviour extends it.
- **T3. Table tests for pure functions.** A slice of `{name, in, want}` and a
  `t.Run` per case.
- **T4. No test frameworks, no mocks.** Standard `testing`,
  `if got != want { t.Fatalf(...) }`.
- **T5. Tests are in the package they test** (`package guard`, not
  `package guard_test`).
- **T6. Failure messages say what was expected and what happened.**
- **T7. Fast and deterministic.** Waits poll with a deadline, never a fixed
  sleep. A test over five seconds needs a comment explaining why.
- **T8. A bug fix starts with a failing test** that reproduces it.

## K. Checks that gate a merge

```
gofmt -l . | tee /dev/stderr | test -z "$(cat)"
go vet ./...
CGO_ENABLED=0 go build ./...
go test -race ./...
```

## R. Rules for coding agents

- **R1. Read this file before writing Go.**
- **R2. Run the K checks before reporting done.** Paste the output in the
  summary. A red check is not done.
- **R3. Shortest working diff.** Touch only what the task needs.
- **R4. No new dependencies, packages, interfaces, or goroutines** without
  naming the rule that allows them (L7, L4, N7/A4, G1) in the summary.
- **R5. Keep the contracts.** `DESIGN.md` fixes the policy file format, the
  audit table, the Consul keys, the flags and the HTTP behaviour. Changing one
  is a separate, explicitly requested task; if a contract turns out to be
  wrong, stop and say so instead of working around it.
- **R6. Mark every deliberate shortcut** with a `ponytail:` comment (C4) and
  list it in the summary.
- **R7. Ask before, not after,** when a task admits two materially different
  designs. Otherwise pick the simpler one and say so.
- **R8. Prefer deleting.**
