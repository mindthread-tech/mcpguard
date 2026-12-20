# deploy: the Consul service mesh for the mcpguard demo

One Consul dev server with Connect on, and three services, each with an Envoy
sidecar in the same network namespace:

- **upstream** listens on `127.0.0.1:9001` only. Its sidecar is the only way in.
- **guard** reaches the upstream through its sidecar on `127.0.0.1:9101`.
- **rogue** has the same sidecar setup, but no intention, so the mesh refuses it.

Intentions deny by default (`* -> *` deny; without it, Consul without ACLs
allows every pair); the one allow is `guard -> upstream`.
Both, and the service registrations, are in [consul.hcl](consul.hcl), loaded by
the server at start. No manual steps.

Until the `mcpguard` binary exists, upstream is a busybox HTTP server and guard
and rogue are idle curl containers. Every line the real binary replaces is
marked `SWAP:` in [compose.yaml](compose.yaml).

## Run

Needs Docker with Compose v2. From this folder:

```bash
./verify.sh
```

It builds the Consul + Envoy image, starts everything, waits (polling, 120s
deadline) until Consul has a leader and both client sidecars know a healthy
upstream endpoint, runs the checks, then runs `docker compose down -v`. Exit
code is non-zero if any check fails.

To keep the stack up and poke at it yourself:

```bash
docker compose up -d --build
```

Published on the host, loopback only: Consul UI and API on
`http://127.0.0.1:8500`, guard on `127.0.0.1:8080`. Stop with:

```bash
docker compose down -v
```

## What each check proves

Probes inside guard's and upstream's network namespaces run in their sidecar
containers (static busybox `wget` in the Consul + Envoy image), so the checks
do not depend on what image guard and upstream run and keep working after the
`SWAP:` edits. Rogue stays a curl container.

1. **guard reaches upstream through its sidecar on 127.0.0.1:9101.** The
   allowed path works end to end: guard's Envoy, mTLS, upstream's Envoy, the
   upstream on its loopback. The mesh carries plain TCP, so any HTTP status
   line coming back was written by the upstream application. This is what
   `--upstream http://127.0.0.1:9101/mcp` relies on.
2. **rogue is refused through its own sidecar.** A service with a valid mesh
   certificate but no intention is cut off by the upstream's sidecar. The check
   also requires that rogue's curl got past its own sidecar (not "connection
   refused") and that the upstream sidecar's RBAC deny counter went up, so it
   cannot pass because something simply was not running.
3. **upstream port 9001 cannot be reached directly.** The upstream answers on
   its own loopback, but rogue gets nothing on `upstream:9001` or its IP. So
   the mesh cannot be skipped: the guard cannot be bypassed.
4. **consul kv put, get and delete on `mcpguard/disabled/user/bob`.** The
   kill-switch key can be set and removed, and from the guard's namespace the
   watch URL `http://consul:8500/v1/kv/mcpguard/disabled/?recurse=true` returns
   200 while it exists and 404 after delete, which is what the guard reads.

## Kill switch

No local `consul` binary is needed; run the CLI inside the server:

```bash
docker compose exec consul consul kv put mcpguard/disabled/user/bob 1
```

```bash
docker compose exec consul consul kv delete mcpguard/disabled/user/bob
```

`mcpguard/disabled/upstream` works the same way for the whole upstream.
