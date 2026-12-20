# deploy: the mcpguard demo on a Consul service mesh

One Consul dev server with Connect on, and three services, each with an Envoy
sidecar in the same network namespace:

- **upstream** runs `mcpguard mock` on `127.0.0.1:9001` only, and requires a
  bearer token. Its sidecar is the only way in.
- **guard** runs `mcpguard serve` on port 8080 (published on
  `127.0.0.1:8080`). It reaches the upstream through its sidecar on
  `127.0.0.1:9101` and holds the upstream token. It reads the kill switch from
  Consul KV, the policy from `../policy.yaml` (mounted read-only), and writes
  the audit log to the `audit` volume at `/data`.
- **rogue** is a curl container with the same sidecar setup as the guard, but
  no intention, so the mesh refuses it.

Intentions deny by default (`* -> *` deny; without it, Consul without ACLs
allows every pair). The one allow is `guard -> upstream`. Both, and the service
registrations, are in [consul.hcl](consul.hcl), loaded by the server at start.
No manual steps.

upstream and guard use `ghcr.io/mindthread-tech/mcpguard:dev`, built from the
root `Dockerfile` (`FROM scratch`, so no shell inside). That image copies
`dist/mcpguard-linux-<arch>`. Both scripts build that binary for the Docker
host's architecture before starting, so they need Go as well as Docker with
Compose v2. The upstream token in [compose.yaml](compose.yaml) is a fake test
value.

## Run

From this folder:

```bash
./verify.sh
```

```bash
./demo.sh
```

Each starts from a clean slate, waits (polling, 120s deadline) until Consul
has a leader and both client sidecars know a healthy upstream endpoint, prints
PASS or FAIL per step, then runs `docker compose down -v`. The exit code is
non-zero if any step fails. `KEEP=1 ./demo.sh` leaves the stack running.
Then stop it with:

```bash
docker compose down -v
```

Published on the host, loopback only: the guard on `http://127.0.0.1:8080/mcp`,
the Consul UI and API on `http://127.0.0.1:8500`.

## What verify.sh proves

Probes inside guard's and upstream's network namespaces run in their sidecar
containers (static busybox `wget` in the Consul + Envoy image), because the
mcpguard image has no shell.

1. **guard reaches upstream through its sidecar on 127.0.0.1:9101.** The
   allowed path works end to end: guard's Envoy, mTLS, upstream's Envoy, the
   upstream on its loopback. The mesh carries plain TCP, so the HTTP status
   line that comes back was written by the upstream itself (401, because the
   probe does not send the guard's token).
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

## What demo.sh shows

With `curl` against the guard, as alice (admin) and bob (support), with
their test tokens from `policy.yaml`:

1. The tool list differs per user.
2. An allowed call.
3. `debug_dump`, which the policy does not declare, is refused.
4. and 5. Private read, then untrusted read, then `email_send` is refused.
6. A user who did only two of the three still gets through.
7. and 8. `consul kv put` disables bob (HTTP 403), and `kv delete` restores him.
9. The rogue service is refused by the mesh.
10. `mcpguard report` from the guard's audit database.

## Kill switch

No local `consul` binary is needed; run the CLI inside the server:

```bash
docker compose exec consul consul kv put mcpguard/disabled/user/bob 1
```

```bash
docker compose exec consul consul kv delete mcpguard/disabled/user/bob
```

`mcpguard/disabled/upstream` works the same way for the whole upstream. The
guard applies a change on its next request.

## Audit report

While the stack is running:

```bash
docker compose exec guard /mcpguard report --db /data/audit.db
```
