# mcpguard: instructions for coding agents

This repository is Go. Before writing or changing any Go code, read
[STYLE.md](STYLE.md). Its rules are mandatory and numbered; cite them.

What this is: a prototype proxy that sits between AI agents and an MCP server
and enforces guardrails. [DESIGN.md](DESIGN.md) is the architecture and the
contracts between the parts; read it before you start.

Layout:

```
cmd/mcpguard/      the one binary: `mcpguard serve | mock | report`
internal/policy/   the rules: parse the policy file, decide one call (pure)
internal/guard/    the proxy: identity, kill switch, forwarding, audit store, report
internal/mock/     fake upstream MCP server for tests and the demo
deploy/            Consul and the Envoy service mesh, demo script
```

Done means these pass and their output is in your summary:

```
gofmt -l .
go vet ./...
CGO_ENABLED=0 go build ./...
go test -race ./...
```

Several agents may work in this folder at the same time, each on its own
directory. Touch only the files your task names. Do not commit, do not switch
branches, do not run `go mod tidy` or `go get` unless your task says so.
