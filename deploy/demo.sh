#!/usr/bin/env bash
# The mcpguard story (DESIGN.md section 7), told with curl against the guard
# on http://127.0.0.1:8080/mcp, through the real mesh. Prints PASS or FAIL per
# step and exits non-zero if any fails. Tears the stack down at the end
# unless KEEP=1 is set.
set -u
cd "$(dirname "$0")"
. ./lib.sh

GUARD=http://127.0.0.1:8080/mcp
KEY=mcpguard/disabled/user/bob

# mcp <user> <method> [params]: one JSON-RPC request to the guard with that
# user's test token (policy.yaml). Prints the body, then "HTTP <code>" on a
# line of its own.
mcp() {
  local params=${3:-"{}"}
  curl -sS -X POST "$GUARD" -H "Authorization: Bearer tok_$1_dev" \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$params}" \
    -w '\nHTTP %{http_code}\n'
}

# call <user> <tool>: tools/call with a small argument.
call() { mcp "$1" tools/call "{\"name\":\"$2\",\"arguments\":{\"customer\":\"acme\"}}"; }

# Tool names in a tools/list reply, space separated.
names() { grep -o '"name":"[a-z_]*"' | cut -d'"' -f4 | tr '\n' ' ' | sed 's/ $//'; }

# The text of a tool result, unescaped, or the error of an HTTP refusal.
text() { sed -n -e 's/.*"text":"\(.*\)"}\].*/\1/p' -e 's/^{"error":"\(.*\)"}$/\1/p' | sed 's/\\"/"/g'; }

code() { tail -n 1 <<<"$1"; }
refused() { grep -q '"isError":true' <<<"$1"; }

# A tool call went through: HTTP 200, and not a refusal.
allowed() { [ "$(code "$1")" = "HTTP 200" ] && ! refused "$1"; }

# Waits until bob's tools/list gets HTTP $1 (the kill switch is applied).
# tools/list is not audited, so waiting leaves no rows in the report.
bob_list_is() { [ "$(code "$(mcp bob tools/list)")" = "HTTP $1" ]; }

if [ "${KEEP:-}" != 1 ]; then trap teardown EXIT; fi
start
wait_for "guard answers alice" sh -c "curl -fsS -o /dev/null -X POST $GUARD -H 'Authorization: Bearer tok_alice_dev' -H 'Content-Type: application/json' -d '{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}'"

echo
echo "1. alice (role admin) and bob (role support) ask for the tool list."
a=$(mcp alice tools/list | names)
b=$(mcp bob tools/list | names)
echo "   alice sees: $a"
echo "   bob sees:   $b"
if [ "$a" = "ping crm_read crm_delete web_fetch email_send" ] && [ "$b" = "ping crm_read web_fetch email_send" ]; then
  pass "the lists differ: bob does not see crm_delete, and nobody sees debug_dump, which the policy does not declare"
else
  fail "tool lists per user"
fi

echo
echo "2. bob reads a customer record (crm_read, tag private)."
r=$(call bob crm_read)
echo "   upstream: $(text <<<"$r")"
if allowed "$r"; then pass "allowed and forwarded to the upstream"; else fail "bob's crm_read" "$r"; fi

echo
echo "3. alice, the admin, calls debug_dump, a tool the policy does not declare."
r=$(call alice debug_dump)
echo "   guard: $(text <<<"$r")"
if refused "$r" && [ "$(code "$r")" = "HTTP 200" ]; then pass "refused by the guard, deny by default"; else fail "alice's debug_dump" "$r"; fi

echo
echo "4. bob fetches a web page (web_fetch, tag untrusted). His session now holds private and untrusted."
r=$(call bob web_fetch)
echo "   upstream: $(text <<<"$r")"
if allowed "$r"; then pass "allowed: reading untrusted content alone is fine"; else fail "bob's web_fetch" "$r"; fi

echo
echo "5. bob sends an email (email_send, tag external)."
r=$(call bob email_send)
echo "   guard: $(text <<<"$r")"
if refused "$r" && text <<<"$r" | grep -q 'private data and untrusted content'; then
  pass "refused: private data + untrusted content + sending out is the one combination that is blocked"
else
  fail "bob's email_send" "$r"
fi

echo
echo "6. alice reads a customer record, then sends an email: two of the three, no untrusted content."
r1=$(call alice crm_read)
r2=$(call alice email_send)
echo "   upstream: $(text <<<"$r1")"
echo "   upstream: $(text <<<"$r2")"
if allowed "$r1" && allowed "$r2"; then pass "both allowed: only all three together are blocked"; else fail "alice's crm_read + email_send" "$r1 / $r2"; fi

echo
echo "7. The operator disables bob: consul kv put $KEY 1"
dc exec -T consul consul kv put "$KEY" 1 | sed 's/^/   consul: /'
wait_for "guard applies the kill switch" bob_list_is 403 | sed 's/^/   /'
r=$(call bob ping)
ra=$(call alice ping)
echo "   bob:   $(code "$r"), $(text <<<"$r")"
echo "   alice: $(text <<<"$ra")"
if [ "$(code "$r")" = "HTTP 403" ] && allowed "$ra"; then
  pass "bob's next call is refused with HTTP 403; alice is not affected"
else
  fail "kill switch on bob" "bob: $r / alice: $ra"
fi

echo
echo "8. The operator restores bob: consul kv delete $KEY"
dc exec -T consul consul kv delete "$KEY" | sed 's/^/   consul: /'
wait_for "guard lifts the kill switch" bob_list_is 200 | sed 's/^/   /'
r=$(call bob ping)
echo "   upstream: $(text <<<"$r")"
if allowed "$r"; then pass "bob's next call goes through again"; else fail "bob after kv delete" "$r"; fi

echo
echo "9. The rogue service tries to reach the upstream through the mesh, skipping the guard."
if rogue_refused; then
  pass "refused by the mesh: no intention allows rogue -> upstream ($detail)"
else
  fail "rogue refused" "$detail"
fi

echo
echo "10. mcpguard report, from the guard's audit database:"
report=$(dc exec -T guard /mcpguard report --db /data/audit.db 2>&1)
sed 's/^/   | /' <<<"$report"
if grep -q '^alice: 4 calls, 1 refused' <<<"$report" && grep -q '^bob: 5 calls, 2 refused' <<<"$report" &&
  grep -q 'debug_dump (deny_tool)' <<<"$report" && grep -q 'email_send (deny_flow)' <<<"$report" &&
  grep -q 'ping (deny_disabled)' <<<"$report"; then
  pass "every call is in the audit log, each refusal with its reason"
else
  fail "report"
fi

echo
if [ "${KEEP:-}" = 1 ]; then
  echo "KEEP=1: the stack is still running. Stop it with: docker compose down -v (in deploy/)"
fi
finish
