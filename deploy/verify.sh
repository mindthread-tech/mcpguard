#!/usr/bin/env bash
# Brings the mesh up, proves only the guard can reach the upstream, tears it
# all down. Prints PASS or FAIL per check; exits non-zero if any check fails.
#
# Probes inside guard's and upstream's network namespaces run in their
# sidecar containers (busybox wget), so this script keeps working after the
# SWAP: lines in compose.yaml put the real mcpguard image in place.
set -u
cd "$(dirname "$0")"

KEY=mcpguard/disabled/user/bob
failures=0

dc() { docker compose "$@"; }
pass() { echo "PASS  $1"; }
fail() { echo "FAIL  $1${2:+ ($2)}"; failures=$((failures + 1)); }

# GET from inside service $1's network namespace; prints the body.
ns_get() { dc exec -T "$1-sidecar" busybox wget -qO- -T 5 "$2"; }

# Status line of a GET from inside service $1's namespace, empty if no HTTP
# reply came back. The mesh path is plain TCP, so any status line on
# 127.0.0.1:9101 was written by the upstream application itself.
ns_status() {
  dc exec -T "$1-sidecar" busybox wget -S -O /dev/null -T 5 "$2" 2>&1 |
    grep -Eo 'HTTP/1\.[01] [0-9]{3}' | head -n 1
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

teardown() {
  echo "--- tearing down"
  out=$(dc down -v --remove-orphans 2>&1) || echo "$out"
  left=$(dc ps -aq 2>&1)
  if [ -z "$left" ]; then echo "nothing left running"; else echo "still present: $left"; fi
}
trap teardown EXIT

echo "--- starting (docker compose up -d --build)"
if ! out=$(dc up -d --build 2>&1); then
  echo "$out"
  exit 1
fi

echo "--- waiting"
wait_for "consul leader (host port 8500)" sh -c 'curl -fsS http://127.0.0.1:8500/v1/status/leader | grep -q :8300'
wait_for "upstream sidecar passing in consul" sh -c "curl -fsS 'http://127.0.0.1:8500/v1/health/connect/upstream?passing' | grep -q upstream-sidecar-proxy"
wait_for "guard envoy has the upstream endpoint" envoy_has_upstream guard
wait_for "rogue envoy has the upstream endpoint" envoy_has_upstream rogue

echo "--- checks"

# 1. guard -> its sidecar (127.0.0.1:9101) -> mTLS -> upstream sidecar -> 127.0.0.1:9001
name="guard reaches upstream through its sidecar on 127.0.0.1:9101"
status=$(ns_status guard http://127.0.0.1:9101/mcp)
if [ -n "$status" ]; then pass "$name (upstream answered: $status)"; else fail "$name" "no HTTP reply"; fi

# 2. rogue has the same sidecar setup but no intention. Its curl must fail
# after reaching the upstream sidecar (not 7 = nothing listening locally),
# and the upstream sidecar must count an RBAC (intention) denial.
name="rogue is refused through its own sidecar on 127.0.0.1:9101"
before=$(rbac_denied)
out=$(dc exec -T rogue curl -sS --max-time 5 http://127.0.0.1:9101/mcp 2>&1)
rc=$?
after=$(rbac_denied)
if [ "$rc" -ne 0 ] && [ "$rc" -ne 7 ] && [ "$after" -gt "$before" ]; then
  pass "$name (curl exit $rc, upstream rbac.denied $before -> $after)"
else
  fail "$name" "curl exit $rc, output: $out, rbac.denied $before -> $after"
fi

# 3. The upstream answers on its own loopback, but not on the network.
name="upstream port 9001 is not reachable from another container"
inside=$(ns_status upstream http://127.0.0.1:9001/mcp)
by_name=$(dc exec -T rogue curl -sS --max-time 5 http://upstream:9001/mcp 2>&1)
rc_name=$?
by_ip=$(dc exec -T rogue curl -sS --max-time 5 http://10.47.11.11:9001/mcp 2>&1)
rc_ip=$?
if [ -n "$inside" ] && [ "$rc_name" -ne 0 ] && [ "$rc_ip" -ne 0 ]; then
  pass "$name (own loopback: $inside; from rogue: curl exit $rc_name by name, $rc_ip by IP)"
else
  fail "$name" "own loopback: '$inside'; by name: $rc_name $by_name; by IP: $rc_ip $by_ip"
fi

# 4. The kill-switch key: the operator CLI writes it, the guard's namespace
# sees it the way the guard's watch does (DESIGN.md section 3), then it is gone.
name="consul kv put, get and delete on $KEY"
watch="http://consul:8500/v1/kv/mcpguard/disabled/?recurse=true"
put=$(dc exec -T consul consul kv put "$KEY" 1 2>&1)
got=$(dc exec -T consul consul kv get "$KEY" 2>&1)
seen=$(ns_status guard "$watch")
del=$(dc exec -T consul consul kv delete "$KEY" 2>&1)
dc exec -T consul consul kv get "$KEY" >/dev/null 2>&1
rc_gone=$?
gone=$(ns_status guard "$watch")
if [ "$got" = 1 ] && [ "${seen#* }" = 200 ] && [ "$rc_gone" -ne 0 ] && [ "${gone#* }" = 404 ]; then
  pass "$name (guard's watch URL: $seen after put, $gone after delete)"
else
  fail "$name" "put: $put; get: $got; watch after put: '$seen'; delete: $del; get after delete exit $rc_gone; watch after delete: '$gone'"
fi

echo "--- $failures check(s) failed"
exit $((failures > 0))
