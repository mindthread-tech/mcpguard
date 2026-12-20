#!/usr/bin/env bash
# Brings the mesh up, proves only the guard can reach the upstream, tears it
# all down. Prints PASS or FAIL per check; exits non-zero if any check fails.
set -u
cd "$(dirname "$0")"
. ./lib.sh

KEY=mcpguard/disabled/user/bob

trap teardown EXIT
start

echo "--- checks"

# 1. guard -> its sidecar (127.0.0.1:9101) -> mTLS -> upstream sidecar ->
# 127.0.0.1:9001. The mesh path is plain TCP, so any status line was written
# by the upstream itself (401 here: this probe does not send the guard's token).
name="guard reaches upstream through its sidecar on 127.0.0.1:9101"
status=$(ns_status guard http://127.0.0.1:9101/mcp)
if [ -n "$status" ]; then pass "$name (the upstream answered: $status)"; else fail "$name" "no HTTP reply"; fi

# 2. rogue has the same sidecar setup but no intention.
name="rogue is refused through its own sidecar on 127.0.0.1:9101"
if rogue_refused; then pass "$name ($detail)"; else fail "$name" "$detail"; fi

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

finish
