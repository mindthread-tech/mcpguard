# mcpguard

A proxy between AI agents and an MCP server that enforces guardrails: a
per-user tool allowlist, an audit log, a kill switch in Consul KV, and one rule
competitors leave open: a session that has read private data and untrusted
content cannot send anything out.

## Tests

```bash
gofmt -l . && go vet ./... && CGO_ENABLED=0 go build ./... && go test -race ./...
```

They need no Docker, network or tokens.

## Demo

Needs Go and Docker with Compose v2. It runs the guard behind a Consul service
mesh, with Envoy sidecars, so that only the guard can reach the upstream:

```bash
deploy/demo.sh
```

`deploy/verify.sh` checks the mesh itself. Both build the Linux binary, start
the stack, print PASS or FAIL per step and tear everything down. Set `KEEP=1` on
`demo.sh` to leave the stack running. See [deploy/README.md](deploy/README.md).

## Kill switch

From `deploy/`, while the stack is running:

```bash
docker compose exec consul consul kv put mcpguard/disabled/user/bob 1
```

```bash
docker compose exec consul consul kv delete mcpguard/disabled/user/bob
```

## Design

[DESIGN.md](DESIGN.md) holds the architecture and the contracts.
[STYLE.md](STYLE.md) holds the rules for code in this repository.
