# Shared by verify.sh and demo.sh (sourced from deploy/): bring the mesh up,
# probe it, tear it down.
#
# Probes inside guard's and upstream's network namespaces run in their
# sidecar containers (busybox wget): the mcpguard image has no shell.

failures=0

dc() { docker compose "$@"; }
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1${2:+ ($2)}"; failures=$((failures + 1)); }

# Prints the number of failures and exits non-zero if there were any.
finish() {
  echo "--- $failures failed"
  exit $((failures > 0))
}

# Polls "$@" until it succeeds or the deadline passes.
wait_for() {
  local what=$1 deadline=$((SECONDS + 120))
  shift
  until "$@" >/dev/null 2>&1; do
    if ((SECONDS >= deadline)); then
      echo "timed out after 120s waiting for: $what"
      return 1
    fi
    sleep 1
  done
  echo "ready: $what"
}

# GET from inside service $1's network namespace; prints the body.
ns_get() { dc exec -T "$1-sidecar" busybox wget -qO- -T 5 "$2"; }

# Status line of a GET from inside service $1's namespace, empty if no HTTP
# reply came back.
ns_status() {
  dc exec -T "$1-sidecar" busybox wget -S -O /dev/null -T 5 "$2" 2>&1 |
    grep -Eo 'HTTP/1\.[01] [0-9]{3}' | head -n 1
}

# Service $1's Envoy knows a healthy endpoint for the upstream service.
envoy_has_upstream() {
  ns_get "$1" http://127.0.0.1:19000/clusters |
    grep -q '^upstream\..*::10\.47\.11\.11:21000::health_flags::healthy$'
}

# Sum of the upstream sidecar's RBAC deny counters (intention refusals).
rbac_denied() {
  ns_get upstream 'http://127.0.0.1:19000/stats?filter=rbac\.denied$' |
    awk '{n += $2} END {print n + 0}'
}

# Tries the upstream from rogue through its own sidecar. Succeeds only if the
# attempt got past rogue's sidecar (curl exit not 7: nothing listening) and
# the upstream sidecar counted an intention denial for it. Sets $detail.
rogue_refused() {
  local before after out rc
  before=$(rbac_denied)
  out=$(dc exec -T rogue curl -sS --max-time 5 http://127.0.0.1:9101/mcp 2>&1)
  rc=$?
  after=$(rbac_denied)
  detail="curl exit $rc, upstream rbac.denied $before -> $after"
  if [ "$rc" -eq 0 ] || [ "$rc" -eq 7 ] || [ "$after" -le "$before" ]; then
    detail="$detail, output: $out"
    return 1
  fi
}

# Builds the Linux binary for the Docker host's architecture (the root
# Dockerfile copies it), starts the stack from a clean slate (a stack left by
# KEEP=1 and its audit volume are removed first) and waits until the mesh is
# ready.
start() {
  local arch out
  arch=$(docker version -f '{{.Server.Arch}}') || exit 1
  echo "--- building dist/mcpguard-linux-$arch"
  (cd .. && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "dist/mcpguard-linux-$arch" ./cmd/mcpguard) || exit 1
  echo "--- starting (docker compose up -d --build)"
  if ! out=$(dc down -v --remove-orphans 2>&1 && dc up -d --build 2>&1); then
    echo "$out"
    exit 1
  fi
  echo "--- waiting"
  wait_for "consul leader (host port 8500)" sh -c 'curl -fsS http://127.0.0.1:8500/v1/status/leader | grep -q :8300'
  wait_for "upstream sidecar passing in consul" sh -c "curl -fsS 'http://127.0.0.1:8500/v1/health/connect/upstream?passing' | grep -q upstream-sidecar-proxy"
  wait_for "guard envoy has the upstream endpoint" envoy_has_upstream guard
  wait_for "rogue envoy has the upstream endpoint" envoy_has_upstream rogue
}

teardown() {
  local out left
  echo "--- tearing down"
  out=$(dc down -v --remove-orphans 2>&1) || echo "$out"
  left=$(dc ps -aq 2>&1)
  if [ -z "$left" ]; then echo "nothing left running"; else echo "still present: $left"; fi
}
