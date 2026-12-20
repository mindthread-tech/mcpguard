package policy

import (
	"os"
	"strings"
	"testing"
	"time"
)

// testPolicy is the sample plus crm_sync, a tool that is both private and external.
const testPolicy = `window: 1h
users:
  - {name: alice, token: tok_a, role: admin}
  - {name: bob, token: tok_b, role: support}
roles:
  admin: {tools: ["*"]}
  support: {tools: [ping, crm_read, web_fetch, email_send, crm_sync]}
tools:
  ping: {tags: []}
  crm_read: {tags: [private]}
  crm_delete: {tags: [private]}
  web_fetch: {tags: [untrusted]}
  email_send: {tags: [external]}
  crm_sync: {tags: [private, external]}
`

func mustParse(t *testing.T, src string) *Policy {
	t.Helper()
	p, err := Parse(strings.NewReader(src))
	if err != nil {
		t.Fatalf("Parse: want no error, got %v", err)
	}
	return p
}

func TestParseErrors(t *testing.T) {
	mustParse(t, testPolicy)
	tests := []struct {
		name, old, new, want string
	}{
		{"unknown top-level key", "window: 1h", "window: 1h\nwindw: 2h", "field windw not found"},
		{"unknown user key", "role: admin}", "role: admin, rol: x}", "field rol not found"},
		{"unknown tool key", "{tags: []}", "{tags: [], tag: []}", "field tag not found"},
		{"unknown tag", "[untrusted]", "[untrustd]", `tool web_fetch has tag "untrustd"`},
		{"undefined role", "role: support}", "role: suport}", `user bob has role "suport", which is not defined`},
		{"missing role", ", role: support}", "}", `user bob has role "", which is not defined`},
		{"role lists undeclared tool", "[ping,", "[ping, crm_export,", "role support lists tool crm_export, which is not declared"},
		{"duplicate name", "name: bob", "name: alice", "user name alice appears twice"},
		{"duplicate token", "token: tok_b", "token: tok_a", "user bob has the same token"},
		{"empty token", "token: tok_b", `token: ""`, "user bob has an empty token"},
		{"missing token", "token: tok_b, ", "", "user bob has an empty token"},
		{"missing window", "window: 1h\n", "", "window must be a positive duration"},
		{"zero window", "window: 1h", "window: 0s", "window must be a positive duration"},
		{"negative window", "window: 1h", "window: -1h", "window must be a positive duration"},
		{"window not a duration", "window: 1h", "window: soon", "cannot unmarshal"},
		{"window without unit", "window: 1h", "window: 3600", "cannot unmarshal"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(testPolicy, tc.old) {
				t.Fatalf("test policy does not contain %q", tc.old)
			}
			_, err := Parse(strings.NewReader(strings.Replace(testPolicy, tc.old, tc.new, 1)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestSamplePolicyParses(t *testing.T) {
	f, err := os.Open("../../policy.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close() // read-only file; a close error changes nothing
	p, err := Parse(f)
	if err != nil {
		t.Fatalf("Parse(policy.yaml): want no error, got %v", err)
	}
	if p.Window != 8*time.Hour {
		t.Fatalf("window: want 8h, got %v", p.Window)
	}
	if u, ok := p.User("tok_bob_dev"); !ok || u.Name != "bob" || u.Role != "support" {
		t.Fatalf("User(tok_bob_dev): want bob/support, got %+v, %v", u, ok)
	}
	if _, ok := p.Tools["debug_dump"]; ok {
		t.Fatal("debug_dump must stay undeclared to prove deny-by-default")
	}
}

func TestUser(t *testing.T) {
	p := mustParse(t, testPolicy)
	tests := []struct {
		name, token, want string
		ok                bool
	}{
		{"alice", "tok_a", "alice", true},
		{"bob", "tok_b", "bob", true},
		{"empty", "", "", false},
		{"prefix", "tok_", "", false},
		{"unknown", "tok_c", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			u, ok := p.User(tc.token)
			if u.Name != tc.want || ok != tc.ok {
				t.Fatalf("User(%q): want %q, %v; got %q, %v", tc.token, tc.want, tc.ok, u.Name, ok)
			}
		})
	}
}

func TestAllowed(t *testing.T) {
	p := mustParse(t, testPolicy)
	tests := []struct {
		role, tool string
		want       bool
	}{
		{"support", "ping", true},
		{"support", "crm_delete", false},
		{"support", "debug_dump", false},
		{"admin", "crm_delete", true},
		{"admin", "debug_dump", false},
		{"nobody", "ping", false},
	}
	for _, tc := range tests {
		t.Run(tc.role+"/"+tc.tool, func(t *testing.T) {
			if got := p.Allowed(tc.role, tc.tool); got != tc.want {
				t.Fatalf("Allowed(%s, %s): want %v, got %v", tc.role, tc.tool, tc.want, got)
			}
		})
	}
}

func TestDecide(t *testing.T) {
	p := mustParse(t, testPolicy)
	both := Session{tagPrivate: 0, tagUntrusted: 0}
	tests := []struct {
		name, role, tool string
		s                Session
		now              float64
		want             Verdict
	}{
		{"undeclared tool", "admin", "debug_dump", nil, 0, VerdictDenyTool},
		{"role does not list tool", "support", "crm_delete", nil, 0, VerdictDenyTool},
		{"undefined role", "nobody", "ping", nil, 0, VerdictDenyTool},
		{"star role", "admin", "crm_delete", nil, 0, VerdictAllow},
		{"external, empty session", "support", "email_send", nil, 0, VerdictAllow},
		{"external, private and untrusted", "support", "email_send", both, 10, VerdictDenyFlow},
		{"external, private and untrusted, star role", "admin", "email_send", both, 10, VerdictDenyFlow},
		{"private read, private and untrusted", "support", "crm_read", both, 10, VerdictAllow},
		{"untrusted read, private and untrusted", "support", "web_fetch", both, 10, VerdictAllow},
		{"external, private and external", "support", "email_send", Session{tagPrivate: 0, tagExternal: 0}, 10, VerdictAllow},
		{"external, untrusted and external", "support", "email_send", Session{tagUntrusted: 0, tagExternal: 0}, 10, VerdictAllow},
		{"own private tag does not count", "support", "crm_sync", Session{tagUntrusted: 0}, 10, VerdictAllow},
		{"held tags block a private external tool", "support", "crm_sync", both, 10, VerdictDenyFlow},
		{"just inside the window", "support", "email_send", both, 3599.999, VerdictDenyFlow},
		{"exactly at the window", "support", "email_send", both, 3600, VerdictAllow},
		{"one tag expired", "support", "email_send", Session{tagPrivate: 0, tagUntrusted: 3000}, 3600, VerdictAllow},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := p.Decide(tc.role, tc.tool, tc.s, tc.now)
			if got != tc.want {
				t.Fatalf("Decide: want %s, got %s (%q)", tc.want, got, reason)
			}
			if (reason == "") != (got == VerdictAllow) {
				t.Fatalf("Decide: reason must be empty exactly for allow, got %s with %q", got, reason)
			}
		})
	}
}

// TestSessionFlow runs calls in order the way the guard does: decide, and add
// the tool's tags only when the call was allowed.
func TestSessionFlow(t *testing.T) {
	p := mustParse(t, testPolicy)
	A, F := VerdictAllow, VerdictDenyFlow
	tests := []struct {
		name  string
		tools []string
		want  []Verdict
	}{
		{"private, untrusted, external", []string{"crm_read", "web_fetch", "email_send"}, []Verdict{A, A, F}},
		{"untrusted, private, external", []string{"web_fetch", "crm_read", "email_send"}, []Verdict{A, A, F}},
		{"private, external", []string{"crm_read", "email_send"}, []Verdict{A, A}},
		{"untrusted, external", []string{"web_fetch", "email_send"}, []Verdict{A, A}},
		{"external before the reads", []string{"email_send", "crm_read", "web_fetch"}, []Verdict{A, A, A}},
		{"external between the reads", []string{"crm_read", "email_send", "web_fetch"}, []Verdict{A, A, A}},
		{"untagged call keeps the block", []string{"crm_read", "web_fetch", "ping", "email_send"}, []Verdict{A, A, A, F}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var s Session
			for i, tool := range tc.tools {
				now := float64(100 + i)
				got, reason := p.Decide("support", tool, s, now)
				if got != tc.want[i] {
					t.Fatalf("call %d (%s): want %s, got %s (%q)", i, tool, tc.want[i], got, reason)
				}
				if got == VerdictAllow {
					s = p.Add(s, tool, now)
				}
			}
		})
	}
}

func TestAdd(t *testing.T) {
	p := mustParse(t, testPolicy)
	s := p.Add(nil, "crm_read", 5)
	if len(s) != 1 || s[tagPrivate] != 5 {
		t.Fatalf("Add(nil, crm_read, 5): want {private: 5}, got %v", s)
	}
	refreshed := p.Add(s, "crm_read", 3000)
	if refreshed[tagPrivate] != 3000 || s[tagPrivate] != 5 {
		t.Fatalf("Add again at 3000: want new private 3000 and old unchanged 5, got %v and %v", refreshed, s)
	}
	if got := p.Add(s, "debug_dump", 9); len(got) != 1 || got[tagPrivate] != 5 {
		t.Fatalf("Add of an undeclared tool: want session unchanged, got %v", got)
	}
}
