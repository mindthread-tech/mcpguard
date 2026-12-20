// Package guard provides the mcpguard proxy between AI agents and one MCP
// server. For each request to /mcp it identifies the caller by bearer token,
// applies the kill switch it watches in Consul KV, applies the tool policy to
// tools/call, forwards what is allowed with the upstream credential in place
// of the caller's, filters tools/list, and writes every tools/call to a
// SQLite audit log, which Report summarises.
//
// Invariant: every tools/call is either forwarded or refused with a reason
// the caller can read, and either way it leaves one row in the audit log.
//
// serve wires it up like this:
//
//	store, err := guard.Open(ctx, "audit.db")
//	g, err := guard.New(guard.Config{Policy: pol, Store: store, Upstream: up, UpstreamToken: tok, Consul: addr})
//	go g.Watch(ctx) // until its first read of Consul every request gets 503
//	http.ListenAndServe(listen, g)
package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"mindthread.at/mcpguard/internal/policy"
)

// verdictDenyDisabled is the audit verdict of a tools/call refused by the kill switch.
const verdictDenyDisabled policy.Verdict = "deny_disabled"

// maxBody bounds a POST body. MCP messages, tool arguments included, are far smaller.
const maxBody = 4 << 20

// Config is what New needs. Every field but UpstreamToken is required.
type Config struct {
	Policy        *policy.Policy
	Store         *Store
	Upstream      string // URL of the upstream MCP endpoint, e.g. http://127.0.0.1:9101/mcp
	UpstreamToken string // bearer credential sent upstream; empty sends none
	Consul        string // Consul HTTP address, e.g. http://127.0.0.1:8500
}

// Guard is the proxy, an http.Handler for POST, GET and DELETE /mcp.
type Guard struct {
	policy        *policy.Policy
	store         *Store
	upstream      *url.URL
	upstreamToken string
	consul        string
	now           func() float64 // Unix seconds; a test sets its own clock
	mux           *http.ServeMux

	mu sync.Mutex // guards sessions and kill (G2)
	// ponytail: session tags live in memory, so a restart forgets them and a
	// second guard instance would not see them; Consul KV when there is a
	// second instance.
	sessions map[string]policy.Session // by user name
	kill     killState
}

// New returns a Guard for cfg. It answers 503 to every request until Watch
// has read the kill switch once.
func New(cfg Config) (*Guard, error) {
	up, err := httpURL(cfg.Upstream)
	if err != nil {
		return nil, fmt.Errorf("upstream: %w", err)
	}
	if _, err := httpURL(cfg.Consul); err != nil {
		return nil, fmt.Errorf("consul: %w", err)
	}
	g := &Guard{
		policy:        cfg.Policy,
		store:         cfg.Store,
		upstream:      up,
		upstreamToken: cfg.UpstreamToken,
		consul:        strings.TrimSuffix(cfg.Consul, "/"),
		now:           func() float64 { return unixSeconds(time.Now()) },
		mux:           http.NewServeMux(),
		sessions:      map[string]policy.Session{},
	}
	g.mux.HandleFunc("POST /mcp", g.handle)
	g.mux.HandleFunc("GET /mcp", g.handle)
	g.mux.HandleFunc("DELETE /mcp", g.handle)
	return g, nil
}

// ServeHTTP answers one request to /mcp (DESIGN.md section 1).
func (g *Guard) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mux.ServeHTTP(w, r)
}

// httpURL checks that s is an absolute http or https URL.
func httpURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("expected an http:// or https:// URL, found %q", s)
	}
	return u, nil
}

// envelope is the part of a JSON-RPC message the guard reads. A message
// without a method is a client's response to the server.
type envelope struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}

// toolParams are the params of a tools/call.
type toolParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// handle runs the steps of DESIGN.md section 1 for one request.
func (g *Guard) handle(w http.ResponseWriter, r *http.Request) {
	// 1. Identity.
	token, isBearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	u, known := g.policy.User(token)
	if !isBearer || !known {
		writeError(w, http.StatusUnauthorized, "missing or unknown bearer token")
		return
	}

	// The envelope is read before the kill switch is applied, so that a
	// refused tools/call can be audited.
	var msg envelope
	var badBody error
	if r.Method == http.MethodPost {
		msg, badBody = readEnvelope(w, r)
	}
	isCall := msg.Method == "tools/call"
	var params toolParams
	if isCall {
		// Malformed params leave the name empty, which the policy refuses as undeclared.
		_ = json.Unmarshal(msg.Params, &params)
	}
	now := g.now()

	g.mu.Lock()
	status, refusal := g.kill.refusal(u.Name)
	verdict, reason := policy.VerdictAllow, ""
	if status == 0 && isCall {
		verdict, reason = g.policy.Decide(u.Role, params.Name, g.sessions[u.Name], now)
	}
	g.mu.Unlock()

	args := string(params.Arguments)
	if args == "" {
		args = "null" // the call sent no arguments
	}
	row := auditRow{ID: newID("call_"), TS: now, User: u.Name, Role: u.Role, Tool: params.Name, Args: args, Verdict: verdict, Reason: reason}

	// 2. Kill switch.
	if status != 0 {
		if isCall {
			row.Verdict, row.Reason = verdictDenyDisabled, refusal
			g.record(r.Context(), row)
		}
		writeError(w, status, refusal)
		return
	}
	// 3. Envelope.
	if badBody != nil {
		writeError(w, http.StatusBadRequest, badBody.Error())
		return
	}
	// 4. to 7.: policy, forward, reply, audit.
	switch msg.Method {
	case "tools/call":
		g.call(w, r, msg.ID, row)
	case "tools/list":
		g.forward(w, r, func(m []byte) ([]byte, error) {
			return filterTools(m, func(tool string) bool { return g.policy.Allowed(u.Role, tool) })
		})
	default: // other methods, notifications, client responses, GET streams, DELETE
		g.forward(w, r, nil)
	}
}

// readEnvelope reads a POST body, puts it back for forwarding, and parses its
// JSON-RPC envelope. The body must be one object: a batch or invalid JSON is
// an error.
func readEnvelope(w http.ResponseWriter, r *http.Request) (envelope, error) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		return envelope{}, fmt.Errorf("read body: %w", err)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if trimmed := bytes.TrimSpace(body); len(trimmed) == 0 || trimmed[0] != '{' {
		return envelope{}, errors.New("body must be one JSON-RPC object; batches are not supported")
	}
	var msg envelope
	if err := json.Unmarshal(body, &msg); err != nil {
		return envelope{}, fmt.Errorf("body is not valid JSON: %w", err)
	}
	return msg, nil
}

// call answers a tools/call that passed the kill switch: a refused one with a
// tool result written by the guard, an allowed one by the upstream. Either
// way it writes row to the audit log.
func (g *Guard) call(w http.ResponseWriter, r *http.Request, id json.RawMessage, row auditRow) {
	if row.Verdict != policy.VerdictAllow {
		g.record(r.Context(), row)
		writeRefusal(w, id, row.Reason)
		return
	}
	// ponytail: calls of one user that are in flight together are each
	// decided on the tags held when they arrived, so two racing calls can slip
	// past the session rule. Tags are added before a result is released, so
	// the agent has not seen the other result yet; reserve tags when deciding
	// if a tool can act on another tool's result upstream.
	row.IsError = true // until a readable result says otherwise
	start := time.Now()
	// Deferred, so that the row is written even when the caller hangs up while
	// the reply is copied (ReverseProxy then panics with http.ErrAbortHandler).
	defer func() {
		row.DurationMS = time.Since(start).Milliseconds()
		g.record(r.Context(), row)
	}()
	g.forward(w, r, func(msg []byte) ([]byte, error) {
		size, failed, err := outcome(msg)
		if err != nil {
			return nil, err
		}
		row.ResultBytes, row.IsError = size, failed
		if !failed {
			// Before the reply is released: the agent never holds a result its
			// session is not tagged with.
			g.mu.Lock()
			g.sessions[row.User] = g.policy.Add(g.sessions[row.User], row.Tool, g.now())
			g.mu.Unlock()
		}
		return msg, nil
	})
}

// record writes row to the audit log. The caller may have hung up, so the
// write ignores the request's cancellation.
func (g *Guard) record(ctx context.Context, row auditRow) {
	if err := g.store.insert(context.WithoutCancel(ctx), row); err != nil {
		// ponytail: a row that cannot be written is logged, and the call is
		// not undone; fail closed when the log becomes a compliance record.
		log.Printf("audit: %v", err)
	}
}

// writeError answers with one of the guard's own HTTP errors, a JSON object (A8).
func writeError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": msg}) // a write error means the caller hung up
}

// writeRefusal answers a tools/call refused by policy with a tool result the
// agent can read, echoing the call's id unchanged (A8).
func writeRefusal(w http.ResponseWriter, id json.RawMessage, reason string) {
	if len(id) == 0 {
		id = json.RawMessage("null") // a tools/call sent as a notification
	}
	text, _ := json.Marshal("blocked by mcpguard: " + reason) // a string always marshals
	w.Header().Set("Content-Type", "application/json")
	// id is valid JSON: it was decoded from the request.
	fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":%s}],"isError":true}}`, id, text) // a write error means the caller hung up
}
