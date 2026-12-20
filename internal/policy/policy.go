// Package policy decides whether one MCP tool call may go ahead: it parses and
// validates the policy file, applies each role's tool allowlist, and applies
// the session rule that stops external tools once a session has touched both
// private data and untrusted content.
//
// Invariant: the package is pure. No I/O beyond the reader given to Parse, no
// clock, no locks, no goroutines. The caller passes the time in and owns, and
// locks, the session state. A *Policy is read-only after Parse.
//
// The guard is expected to call it like this:
//
//	pol, err := policy.Parse(f)    // once at start-up; an error stops start-up
//	u, ok := pol.User(token)       // every request; !ok means HTTP 401
//	pol.Allowed(u.Role, name)      // tools/list: keep a tool only when true
//
//	// tools/call: decide under the guard's lock, forward without holding it,
//	// then, only if the result is not an error, add the tags under the lock.
//	verdict, reason := pol.Decide(u.Role, tool, sessions[u.Name], now)
//	sessions[u.Name] = pol.Add(sessions[u.Name], tool, now)
package policy

import (
	"crypto/subtle"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"gopkg.in/yaml.v3"
)

// Verdict is the outcome of Decide. Its string is the value the audit log stores.
type Verdict string

// The verdicts Decide returns. The guard adds deny_disabled for the kill switch.
const (
	// VerdictAllow lets the call through.
	VerdictAllow Verdict = "allow"
	// VerdictDenyTool refuses a tool that is undeclared or not listed for the caller's role.
	VerdictDenyTool Verdict = "deny_tool"
	// VerdictDenyFlow refuses an external tool while the session holds both private and untrusted.
	VerdictDenyFlow Verdict = "deny_flow"
)

const (
	tagPrivate   = "private"
	tagUntrusted = "untrusted"
	tagExternal  = "external"
	anyTool      = "*"
)

// Policy is a parsed, validated policy file. Build it with Parse.
type Policy struct {
	// Window is how long a session keeps a tag after the last call that added it.
	Window time.Duration `yaml:"window"`
	// Users are the callers, each found by its bearer token.
	Users []User `yaml:"users"`
	// Roles maps a role name to the tools it may call.
	Roles map[string]Role `yaml:"roles"`
	// Tools maps every callable tool name to its tags.
	Tools map[string]Tool `yaml:"tools"`
}

// User is one caller of the guard.
type User struct {
	Name  string `yaml:"name"`  // sessions are keyed by it
	Token string `yaml:"token"` // bearer token; never log it
	Role  string `yaml:"role"`  // a key of Policy.Roles
}

// Role lists the tool names a role may call; "*" means every declared tool.
type Role struct {
	Tools []string `yaml:"tools"`
}

// Tool lists a tool's tags: private, untrusted, external.
type Tool struct {
	Tags []string `yaml:"tags"`
}

// Session records what one user's successful calls have touched: each tag
// maps to the Unix seconds of the last such call carrying it. The guard keeps
// one per user name; nil is an empty session.
type Session map[string]float64

// Parse reads a policy file from r and validates it. Unknown keys and every
// rule in DESIGN.md section 2 are errors that name what is wrong.
func Parse(r io.Reader) (*Policy, error) {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) validate() error {
	if p.Window <= 0 {
		return fmt.Errorf("policy: window must be a positive duration such as 8h, found %v", p.Window)
	}
	for _, name := range slices.Sorted(maps.Keys(p.Tools)) {
		for _, tag := range p.Tools[name].Tags {
			if tag != tagPrivate && tag != tagUntrusted && tag != tagExternal {
				return fmt.Errorf("policy: tool %s has tag %q, expected private, untrusted or external", name, tag)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(p.Roles)) {
		for _, tool := range p.Roles[name].Tools {
			if _, ok := p.Tools[tool]; !ok && tool != anyTool {
				return fmt.Errorf("policy: role %s lists tool %s, which is not declared", name, tool)
			}
		}
	}
	names := map[string]bool{}
	tokens := map[string]bool{}
	for _, u := range p.Users {
		if u.Token == "" {
			return fmt.Errorf("policy: user %s has an empty token", u.Name)
		}
		if names[u.Name] {
			return fmt.Errorf("policy: user name %s appears twice", u.Name)
		}
		if tokens[u.Token] {
			return fmt.Errorf("policy: user %s has the same token as an earlier user", u.Name)
		}
		if _, ok := p.Roles[u.Role]; !ok {
			return fmt.Errorf("policy: user %s has role %q, which is not defined", u.Name, u.Role)
		}
		names[u.Name] = true
		tokens[u.Token] = true
	}
	return nil
}

// User returns the user whose bearer token is token, and false when there is none.
func (p *Policy) User(token string) (User, bool) {
	// ponytail: linear scan of all users per request; index by a token hash when users number in the thousands.
	for _, u := range p.Users {
		// Constant time, so response timing does not tell how much of a token matched.
		if subtle.ConstantTimeCompare([]byte(u.Token), []byte(token)) == 1 {
			return u, true
		}
	}
	return User{}, false
}

// Allowed reports whether role may call tool: the tool is declared and the
// role lists it or "*". An undefined role may call nothing.
func (p *Policy) Allowed(role, tool string) bool {
	if _, ok := p.Tools[tool]; !ok {
		return false
	}
	listed := p.Roles[role].Tools
	return slices.Contains(listed, tool) || slices.Contains(listed, anyTool)
}

// Decide judges one tools/call to tool by a caller with role whose session is
// s, at now in Unix seconds. The reason is for a human; it is empty for
// VerdictAllow.
func (p *Policy) Decide(role, tool string, s Session, now float64) (Verdict, string) {
	if _, ok := p.Tools[tool]; !ok {
		return VerdictDenyTool, fmt.Sprintf("tool %s is not declared in the policy", tool)
	}
	if !p.Allowed(role, tool) {
		return VerdictDenyTool, fmt.Sprintf("role %s may not call tool %s", role, tool)
	}
	// Only tags the session already holds count, not the tool's own.
	if slices.Contains(p.Tools[tool].Tags, tagExternal) && p.held(s, tagPrivate, now) && p.held(s, tagUntrusted, now) {
		return VerdictDenyFlow, fmt.Sprintf("tool %s sends data out, and this session read private data and untrusted content within the last %v", tool, p.Window)
	}
	return VerdictAllow, ""
}

// held reports whether s holds tag at now: from its last add until Window
// later, that end excluded.
func (p *Policy) held(s Session, tag string, now float64) bool {
	last, ok := s[tag]
	return ok && now < last+p.Window.Seconds()
}

// Add returns a copy of s in which every tag of tool is held from now on. The
// guard calls it after a forwarded call to tool succeeds. s may be nil and is
// not changed.
func (p *Policy) Add(s Session, tool string, now float64) Session {
	out := Session{}
	maps.Copy(out, s)
	for _, tag := range p.Tools[tool].Tags {
		out[tag] = now
	}
	return out
}
