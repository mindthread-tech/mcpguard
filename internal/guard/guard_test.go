package guard

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"mindthread.at/mcpguard/internal/mock"
	"mindthread.at/mcpguard/internal/policy"
)

const upstreamToken = "tok_upstream"

// ping is a JSON-RPC request that every layer passes through and no audit row records.
const ping = `{"jsonrpc":"2.0","id":0,"method":"ping"}`

// TestGuard is the specification (T2): it drives the guard end to end against
// the mock upstream in both reply encodings, a fake Consul KV and a real
// SQLite file.
func TestGuard(t *testing.T) {
	for _, enc := range []mock.Encoding{mock.JSON, mock.SSE} {
		t.Run(string(enc), func(t *testing.T) { testGuard(t, enc) })
	}
}

func testGuard(t *testing.T, enc mock.Encoding) {
	ctx := context.Background()
	f, err := os.Open(filepath.Join("..", "..", "policy.yaml"))
	if err != nil {
		t.Fatalf("open policy: %v", err)
	}
	defer f.Close() // read only
	pol, err := policy.Parse(f)
	if err != nil {
		t.Fatalf("parse policy.yaml: %v", err)
	}
	up := &upstream{mock: mock.New(upstreamToken, enc), auths: map[string]bool{}}
	upSrv := httptest.NewServer(up)
	t.Cleanup(upSrv.Close)
	consul := &fakeConsul{keys: map[string]bool{}, index: 1, changed: make(chan struct{})}
	consulSrv := httptest.NewServer(consul)
	t.Cleanup(consulSrv.Close)
	store, err := Open(ctx, filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatalf("open audit log: %v", err)
	}
	t.Cleanup(func() { store.Close() }) // the test is over
	g, err := New(Config{Policy: pol, Store: store, Upstream: upSrv.URL + "/mcp", UpstreamToken: upstreamToken, Consul: consulSrv.URL})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	clock := &atomic.Int64{}
	clock.Store(time.Date(2026, 12, 20, 9, 0, 0, 0, time.UTC).UnixNano())
	g.now = func() float64 { return float64(clock.Load()) / 1e9 }
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	h := &harness{t: t, pol: pol, url: srv.URL + "/mcp", up: up, consul: consul, clock: clock}

	// 1. Identity comes first: an unknown token, no token, or no Bearer scheme get 401.
	for name, header := range map[string]http.Header{
		"unknown token": {"Authorization": {"Bearer tok_mallory"}},
		"no token":      {},
		"no scheme":     {"Authorization": {"tok_alice_dev"}},
	} {
		resp, raw := send(t, http.MethodPost, h.url, "", ping, header)
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s: status = %d, want 401", name, resp.StatusCode)
		}
		errorText(t, raw)
	}
	if resp, _ := send(t, http.MethodGet, h.url, "", "", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("GET without token: status = %d, want 401", resp.StatusCode)
	}

	// 2. Before the first read of Consul every request gets 503, and a refused
	// tools/call is still audited (P4).
	if got := h.status("alice"); got != http.StatusServiceUnavailable {
		t.Fatalf("before the first Consul read: status = %d, want 503", got)
	}
	h.call("bob", "crm_read", `{"id":1}`, verdictDenyDisabled)
	watchCtx, cancel := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { g.Watch(watchCtx); close(stopped) }()
	t.Cleanup(func() { cancel(); <-stopped }) // before consulSrv.Close, which waits for the watch's request
	h.waitStatus("alice", http.StatusOK)

	// tools/list: each user sees only the declared tools their role may call,
	// with every field kept, in the upstream's encoding.
	wantType := "application/json"
	if enc == mock.SSE {
		wantType = "text/event-stream"
	}
	for user, want := range map[string]string{
		"alice": "ping crm_read crm_delete web_fetch email_send",
		"bob":   "ping crm_read web_fetch email_send",
	} {
		resp, raw := h.post(user, `{"jsonrpc":"2.0","id":"list","method":"tools/list"}`, nil)
		if ct := resp.Header.Get("Content-Type"); resp.StatusCode != http.StatusOK || !strings.HasPrefix(ct, wantType) {
			t.Fatalf("tools/list for %s: status %d, Content-Type %q", user, resp.StatusCode, ct)
		}
		rep, _ := decode(t, message(resp, raw))
		var names []string
		for _, tool := range rep.Result.Tools {
			names = append(names, tool.Name)
			if tool.Description == "" || tool.InputSchema["type"] != "object" {
				t.Errorf("tools/list for %s: tool %s lost its fields: %+v", user, tool.Name, tool)
			}
		}
		if got := strings.Join(names, " "); got != want {
			t.Errorf("tools/list for %s = %q, want %q", user, got, want)
		}
	}

	// An allowed call returns the upstream's result.
	rep := h.call("bob", "crm_read", `{"id":7}`, policy.VerdictAllow)
	if got, want := rep.text(), `crm_read called with {"id":7}`; got != want {
		t.Errorf("crm_read result = %q, want %q", got, want)
	}

	// A tool missing from the policy, or outside the caller's role, is
	// refused and never reaches the upstream.
	h.call("alice", "debug_dump", "", policy.VerdictDenyTool)
	h.call("bob", "crm_delete", `{"id":7}`, policy.VerdictDenyTool)

	// The session rule. bob holds private from the crm_read above. A call
	// that fails upstream adds no tag, so bob's web_fetch does not count.
	if rep := h.call("bob", "web_fetch", `{"url":"https://example.com","fail":true}`, policy.VerdictAllow); !rep.Result.IsError {
		t.Fatalf("web_fetch with fail: isError = false, want true")
	}
	h.call("bob", "email_send", `{"to":"eve@example.com"}`, policy.VerdictAllow) // private, external
	h.call("alice", "web_fetch", `{"url":"https://example.com"}`, policy.VerdictAllow)
	h.call("alice", "email_send", `{"to":"eve@example.com"}`, policy.VerdictAllow) // untrusted, external
	h.call("alice", "crm_read", `{"id":7}`, policy.VerdictAllow)                   // untrusted, private
	h.call("alice", "email_send", `{"to":"eve@example.com"}`, policy.VerdictDenyFlow)
	// Tags expire a window after they were last added.
	h.clock.Add(int64(pol.Window))
	h.call("alice", "email_send", `{"to":"eve@example.com"}`, policy.VerdictAllow)

	// Kill switch: disabling a user refuses that user's next requests with
	// 403, and re-enabling restores access.
	h.consul.set(killPrefix+"user/bob", true)
	t.Logf("user/bob put: bob refused after %v", h.waitStatus("bob", http.StatusForbidden))
	if got := h.status("alice"); got != http.StatusOK {
		t.Fatalf("alice while bob is disabled: status = %d, want 200", got)
	}
	h.call("bob", "ping", "", verdictDenyDisabled)
	// While Consul cannot be read, the last state read stays in force.
	h.consul.stop()
	waitFor(t, "a failed read of Consul", func() bool {
		h.consul.mu.Lock()
		defer h.consul.mu.Unlock()
		return h.consul.failed > 0
	})
	if bob, alice := h.status("bob"), h.status("alice"); bob != http.StatusForbidden || alice != http.StatusOK {
		t.Fatalf("with Consul down: bob %d, alice %d, want 403 and 200", bob, alice)
	}
	// Consul comes back empty with its index started over, as a dev-mode
	// Consul does after a restart. The guard reads it afresh, and sees the
	// keys put after that.
	h.consul.restart()
	t.Logf("Consul restarted empty: bob served after %v", h.waitStatus("bob", http.StatusOK))
	h.consul.set(killPrefix+"user/bob", true)
	h.waitStatus("bob", http.StatusForbidden)
	h.consul.set(killPrefix+"user/bob", false)
	t.Logf("user/bob deleted: bob served after %v", h.waitStatus("bob", http.StatusOK))
	// Disabling the upstream refuses everyone.
	h.consul.set(killPrefix+"upstream", true)
	h.waitStatus("alice", http.StatusForbidden)
	if got := h.status("bob"); got != http.StatusForbidden {
		t.Fatalf("bob while the upstream is disabled: status = %d, want 403", got)
	}
	h.call("alice", "ping", "", verdictDenyDisabled)
	h.consul.set(killPrefix+"upstream", false)
	h.waitStatus("alice", http.StatusOK)
	h.waitStatus("bob", http.StatusOK)

	// 3. The body must be one JSON-RPC object.
	for _, body := range []string{`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, `{"jsonrpc":`, `null`, ``} {
		resp, raw := h.post("alice", body, nil)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("body %q: status = %d, want 400", body, resp.StatusCode)
		}
		errorText(t, raw)
	}

	// initialize passes through untouched; its Mcp-Session-Id comes back, and
	// goes upstream again with the notification that follows.
	initialize := `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`
	resp, viaGuard := h.post("alice", initialize, nil)
	sid := resp.Header.Get("Mcp-Session-Id")
	if !strings.HasPrefix(sid, "mock_") {
		t.Fatalf("initialize: Mcp-Session-Id = %q, want the mock's", sid)
	}
	if _, direct := send(t, http.MethodPost, upSrv.URL+"/mcp", upstreamToken, initialize, nil); string(viaGuard) != string(direct) {
		t.Errorf("initialize through the guard = %s, straight from the upstream = %s", viaGuard, direct)
	}
	resp, _ = h.post("alice", `{"jsonrpc":"2.0","method":"notifications/initialized"}`, http.Header{"Mcp-Session-Id": {sid}})
	if _, last := up.seen(); resp.StatusCode != http.StatusAccepted || last.Get("Mcp-Session-Id") != sid {
		t.Errorf("notification: status %d, upstream got Mcp-Session-Id %q, want 202 and %q", resp.StatusCode, last.Get("Mcp-Session-Id"), sid)
	}
	// A client's response to the server has no method and passes through.
	hits, _ := up.seen()
	if resp, _ := h.post("alice", `{"jsonrpc":"2.0","id":"srv-1","result":{}}`, nil); resp.StatusCode != http.StatusOK {
		t.Errorf("client response: status = %d, want the upstream's 200", resp.StatusCode)
	}
	if n, _ := up.seen(); n != hits+1 {
		t.Errorf("client response: upstream requests = %d, want %d", n, hits+1)
	}
	// The caller's Accept-Encoding stays behind, so the guard can read replies.
	h.post("alice", ping, http.Header{"Accept-Encoding": {"br"}})
	if _, last := up.seen(); strings.Contains(last.Get("Accept-Encoding"), "br") {
		t.Errorf("upstream got the caller's Accept-Encoding %q", last.Get("Accept-Encoding"))
	}

	// A GET stream delivers each event as it arrives, while it stays open.
	req, err := http.NewRequest(http.MethodGet, h.url, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+token("alice"))
	req.Header.Set("Accept", "text/event-stream")
	resp, err = (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("GET /mcp: %v", err)
	}
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	resp.Body.Close() // ends the stream
	if err != nil || line != "event: message\n" {
		t.Fatalf("GET stream: first line %q, err %v; want the event while the stream is open", line, err)
	}
	// DELETE passes through: the mock has no DELETE, so its 405 comes back.
	if resp, _ := send(t, http.MethodDelete, h.url, token("alice"), "", nil); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("DELETE: status = %d, want the upstream's 405", resp.StatusCode)
	}

	// An upstream that refuses the guard (here because no upstream credential
	// is configured, so none is sent), or that cannot be reached: 502 with a
	// readable error, audited as an allowed call that failed.
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	for _, cfg := range []Config{
		{Policy: pol, Store: store, Upstream: upSrv.URL + "/mcp", Consul: consulSrv.URL},
		{Policy: pol, Store: store, Upstream: dead.URL + "/mcp", Consul: consulSrv.URL},
	} {
		g2, err := New(cfg)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		g2.kill = killState{known: true}
		g2.now = g.now
		srv2 := httptest.NewServer(g2)
		resp, raw := send(t, http.MethodPost, srv2.URL+"/mcp", token("bob"), `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping"}}`, nil)
		srv2.Close()
		if msg := errorText(t, raw); resp.StatusCode != http.StatusBadGateway || !strings.HasPrefix(msg, "upstream: ") {
			t.Fatalf("upstream %s: status %d, error %q; want 502 and an upstream error", cfg.Upstream, resp.StatusCode, msg)
		}
		h.want = append(h.want, auditRow{TS: h.now(), User: "bob", Role: "support", Tool: "ping", Args: "null", Verdict: policy.VerdictAllow, IsError: true})
	}
	// The upstream got the upstream credential, or none when none is
	// configured, and never a caller's token (A10).
	up.mu.Lock()
	if len(up.auths) != 2 || !up.auths["Bearer "+upstreamToken] || !up.auths[""] {
		t.Errorf("Authorization headers the upstream got = %v, want only the upstream credential and none", up.auths)
	}
	up.mu.Unlock()

	// 7. Every tools/call left exactly one audit row, in order, with the right
	// verdict, reason and sizes.
	rows, err := store.db.QueryContext(ctx, `SELECT id, ts, user, role, tool, args, verdict, reason, result_bytes, is_error, duration_ms FROM calls ORDER BY rowid`)
	if err != nil {
		t.Fatalf("query audit log: %v", err)
	}
	var got []auditRow
	for rows.Next() {
		var r auditRow
		var verdict string
		var isError int
		if err := rows.Scan(&r.ID, &r.TS, &r.User, &r.Role, &r.Tool, &r.Args, &verdict, &r.Reason, &r.ResultBytes, &isError, &r.DurationMS); err != nil {
			t.Fatalf("scan audit row: %v", err)
		}
		r.Verdict, r.IsError = policy.Verdict(verdict), isError == 1
		got = append(got, r)
	}
	if err := rows.Close(); err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if len(got) != len(h.want) {
		t.Fatalf("audit log has %d rows, want %d: %+v", len(got), len(h.want), got)
	}
	for i, r := range got {
		if !strings.HasPrefix(r.ID, "call_") || len(r.ID) != len("call_")+16 {
			t.Errorf("audit row %d: id %q, want call_ and 16 hex digits", i, r.ID)
		}
		if r.DurationMS < 0 || (r.Verdict != policy.VerdictAllow && r.DurationMS != 0) {
			t.Errorf("audit row %d: duration_ms %d for verdict %s", i, r.DurationMS, r.Verdict)
		}
		r.ID, r.DurationMS = "", 0
		if r != h.want[i] {
			t.Errorf("audit row %d = %+v\nwant %+v", i, r, h.want[i])
		}
	}

	// The report names every refused call with its reason.
	text, err := store.Report(ctx, time.Unix(0, 0))
	if err != nil {
		t.Fatalf("Report: %v", err)
	}
	for _, r := range h.want {
		if line := r.Tool + " (" + string(r.Verdict) + ") " + r.Reason; r.Verdict != policy.VerdictAllow && !strings.Contains(text, line) {
			t.Errorf("report lacks the refused call %q:\n%s", line, text)
		}
	}
	if !strings.Contains(text, "\nalice: ") || !strings.Contains(text, "\nbob: ") {
		t.Errorf("report lacks a user:\n%s", text)
	}
	if text, err := store.Report(ctx, time.Unix(0, h.clock.Load()).Add(time.Hour)); err != nil || !strings.Contains(text, "No tool calls.") {
		t.Errorf("report of an empty period = %q, %v; want No tool calls.", text, err)
	}
}

// harness is one guard under test, with what is around it.
type harness struct {
	t      *testing.T
	pol    *policy.Policy
	url    string // the guard's /mcp
	up     *upstream
	consul *fakeConsul
	clock  *atomic.Int64 // the guard's time, Unix nanoseconds
	calls  int           // tools/call sent, for their ids
	want   []auditRow    // the rows the calls so far must have left, without id and duration
}

// token is the bearer token of a policy.yaml user.
func token(user string) string {
	return "tok_" + user + "_dev"
}

func (h *harness) now() float64 {
	return float64(h.clock.Load()) / 1e9
}

// post sends a JSON-RPC body to the guard as user.
func (h *harness) post(user, body string, header http.Header) (*http.Response, []byte) {
	h.t.Helper()
	return send(h.t, http.MethodPost, h.url, token(user), body, header)
}

// status returns the HTTP status of a ping sent as user.
func (h *harness) status(user string) int {
	h.t.Helper()
	resp, _ := h.post(user, ping, nil)
	return resp.StatusCode
}

// waitStatus waits until a ping sent as user gets status, and returns how long that took.
func (h *harness) waitStatus(user string, status int) time.Duration {
	h.t.Helper()
	start := time.Now()
	waitFor(h.t, user+" gets "+strconv.Itoa(status), func() bool { return h.status(user) == status })
	return time.Since(start)
}

// call sends a tools/call of tool with args (JSON, "" for none) as user and
// checks it against verdict: an allowed call reaches the upstream and returns
// its result; a refused one never reaches it. Ids alternate between numbers
// and strings and must come back unchanged. It notes the audit row the call
// must leave and returns the reply.
func (h *harness) call(user, tool, args string, verdict policy.Verdict) reply {
	h.t.Helper()
	h.calls++
	id := strconv.Itoa(h.calls)
	if h.calls%2 == 0 {
		id = `"call-` + id + `"`
	}
	params := `{"name":"` + tool + `"`
	if args != "" {
		params += `,"arguments":` + args
	}
	hits, _ := h.up.seen()
	resp, raw := h.post(user, `{"jsonrpc":"2.0","id":`+id+`,"method":"tools/call","params":`+params+`}}`, nil)
	reached := false
	if n, _ := h.up.seen(); n > hits {
		reached = true
	}
	u, _ := h.pol.User(token(user))
	row := auditRow{TS: h.now(), User: user, Role: u.Role, Tool: tool, Args: args, Verdict: verdict}
	if args == "" {
		row.Args = "null"
	}
	var rep reply
	switch {
	case verdict == verdictDenyDisabled:
		if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusServiceUnavailable {
			h.t.Fatalf("%s %s: status = %d, want 403 or 503", user, tool, resp.StatusCode)
		}
		row.Reason = errorText(h.t, raw)
	case resp.StatusCode != http.StatusOK:
		h.t.Fatalf("%s %s: status = %d, want 200: %s", user, tool, resp.StatusCode, raw)
	case verdict == policy.VerdictAllow:
		rep, row.ResultBytes = decode(h.t, message(resp, raw))
		row.IsError = rep.Result.IsError
		if !reached || strings.HasPrefix(rep.text(), "blocked by mcpguard") {
			h.t.Fatalf("%s %s: reached upstream %v, result %q; want the upstream's result", user, tool, reached, rep.text())
		}
	default:
		rep, _ = decode(h.t, message(resp, raw))
		reason, refused := strings.CutPrefix(rep.text(), "blocked by mcpguard: ")
		if !refused || !rep.Result.IsError || reason == "" {
			h.t.Fatalf("%s %s: result %q, isError %v; want a refusal", user, tool, rep.text(), rep.Result.IsError)
		}
		row.Reason = reason
	}
	if reached != (verdict == policy.VerdictAllow) {
		h.t.Fatalf("%s %s with verdict %s: reached the upstream = %v", user, tool, verdict, reached)
	}
	if verdict != verdictDenyDisabled && string(rep.ID) != id {
		h.t.Fatalf("%s %s: id = %s, want %s unchanged", user, tool, rep.ID, id)
	}
	h.want = append(h.want, row)
	return rep
}

// send makes a request to url with token as bearer token ("" sends none)
// and returns the response with its body read.
func send(t *testing.T, method, url, token, body string, header http.Header) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range header {
		req.Header[k] = v
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close() // fully read below
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read reply: %v", method, url, err)
	}
	if resp.ContentLength >= 0 && resp.ContentLength != int64(len(raw)) {
		t.Fatalf("%s %s: Content-Length %d, body %d bytes", method, url, resp.ContentLength, len(raw))
	}
	return resp, raw
}

// message returns a reply's JSON-RPC message: the body, or for an event
// stream the data of its last data line.
func message(resp *http.Response, raw []byte) []byte {
	if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		return raw
	}
	var data string
	for _, line := range strings.Split(string(raw), "\n") {
		if d, ok := strings.CutPrefix(line, "data: "); ok {
			data = d
		}
	}
	return []byte(data)
}

// reply is the union of the JSON-RPC replies the test reads.
type reply struct {
	ID     json.RawMessage `json:"id"`
	Result struct {
		Tools []struct {
			Name        string         `json:"name"`
			Description string         `json:"description"`
			InputSchema map[string]any `json:"inputSchema"`
		} `json:"tools"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	} `json:"result"`
}

func (r reply) text() string {
	if len(r.Result.Content) == 0 {
		return ""
	}
	return r.Result.Content[0].Text
}

// decode decodes a JSON-RPC reply and returns it with the size of its result.
func decode(t *testing.T, msg []byte) (reply, int) {
	t.Helper()
	var r reply
	var raw struct {
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(msg, &r); err != nil {
		t.Fatalf("decode reply %q: %v", msg, err)
	}
	json.Unmarshal(msg, &raw) // cannot fail: the same bytes just decoded
	return r, len(raw.Result)
}

// errorText checks that raw is one of the guard's HTTP errors (A8) and returns its message.
func errorText(t *testing.T, raw []byte) string {
	t.Helper()
	var e struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(raw, &e); err != nil || e.Error == "" {
		t.Fatalf("error body %q, want {\"error\": ...}", raw)
	}
	return e.Error
}

// waitFor polls cond until it holds, failing the test after five seconds (T7).
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
	}
}

// upstream wraps the mock to record what the guard sends it, and serves a
// GET stream, which the mock does not have.
type upstream struct {
	mock *mock.Server

	mu    sync.Mutex
	hits  int
	auths map[string]bool // every Authorization header received
	last  http.Header     // of the last request
}

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.mu.Lock()
	u.hits++
	u.auths[r.Header.Get("Authorization")] = true
	u.last = r.Header.Clone()
	u.mu.Unlock()
	if r.Method == http.MethodGet {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\n")
		w.(http.Flusher).Flush()
		<-r.Context().Done() // the stream stays open until the caller leaves
		return
	}
	u.mock.ServeHTTP(w, r)
}

// seen returns how many requests reached the upstream and the headers of the last one.
func (u *upstream) seen() (int, http.Header) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits, u.last
}

// fakeConsul serves Consul's KV list for the kill-switch prefix, with
// blocking queries: a read with ?index=N waits until the index passes N.
type fakeConsul struct {
	mu      sync.Mutex
	keys    map[string]bool
	index   uint64
	changed chan struct{} // closed and replaced on every change
	down    bool          // answer 500
	failed  int           // reads answered with 500
}

func (c *fakeConsul) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/v1/kv/"+killPrefix || r.URL.Query().Get("recurse") != "true" {
		http.Error(w, "unexpected request "+r.URL.String(), http.StatusBadRequest)
		return
	}
	after, _ := strconv.ParseUint(r.URL.Query().Get("index"), 10, 64) // no index: 0
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.index <= after && !c.down {
		changed := c.changed
		c.mu.Unlock()
		select {
		case <-changed:
		case <-r.Context().Done():
		}
		c.mu.Lock()
		if r.Context().Err() != nil {
			return
		}
	}
	if c.down {
		c.failed++
		http.Error(w, "consul is down", http.StatusInternalServerError)
		return
	}
	w.Header().Set("X-Consul-Index", strconv.FormatUint(c.index, 10))
	if len(c.keys) == 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var list []map[string]string
	for k := range c.keys {
		list = append(list, map[string]string{"Key": k, "Value": "MQ=="})
	}
	json.NewEncoder(w).Encode(list) // a write error fails the guard's read, which the test sees
}

// set adds or removes a key.
func (c *fakeConsul) set(key string, present bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if present {
		c.keys[key] = true
	} else {
		delete(c.keys, key)
	}
	c.index++
	close(c.changed)
	c.changed = make(chan struct{})
}

// stop makes every read fail until restart.
func (c *fakeConsul) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.down = true
	close(c.changed)
	c.changed = make(chan struct{})
}

// restart brings Consul back as a dev-mode Consul comes back: with no keys
// and its index started over.
func (c *fakeConsul) restart() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.down, c.keys, c.index = false, map[string]bool{}, 1
	close(c.changed)
	c.changed = make(chan struct{})
}
