package mock

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// reply is the union of every result shape the mock sends.
type reply struct {
	ID     json.RawMessage `json:"id"`
	Result struct {
		ProtocolVersion string         `json:"protocolVersion"`
		Capabilities    map[string]any `json:"capabilities"`
		Tools           []tool         `json:"tools"`
		Content         []content      `json:"content"`
		IsError         bool           `json:"isError"`
	} `json:"result"`
	Error *rpcError `json:"error"`
}

// post sends body to srv's /mcp with the given Authorization header ("" sends none).
func post(t *testing.T, srv *httptest.Server, auth, body string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/mcp", strings.NewReader(body))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST /mcp: %v", err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

// decode checks for a 200 application/json reply and decodes it.
func decode(t *testing.T, resp *http.Response) reply {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	var r reply
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		t.Fatalf("decode reply: %v", err)
	}
	return r
}

func newServer(t *testing.T, token string, enc Encoding) (*Server, *httptest.Server) {
	t.Helper()
	s := New(token, enc)
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return s, srv
}

func TestInitialize(t *testing.T) {
	_, srv := newServer(t, "", JSON)

	resp := post(t, srv, "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if resp.Header.Get("Mcp-Session-Id") == "" {
		t.Fatalf("initialize reply has no Mcp-Session-Id header")
	}
	r := decode(t, resp)
	if string(r.ID) != "1" {
		t.Fatalf("id = %s, want 1", r.ID)
	}
	if r.Result.ProtocolVersion != "2025-03-26" {
		t.Fatalf("protocolVersion = %q, want the client's 2025-03-26", r.Result.ProtocolVersion)
	}
	if _, ok := r.Result.Capabilities["tools"]; !ok {
		t.Fatalf("capabilities = %v, want a tools entry", r.Result.Capabilities)
	}

	r = decode(t, post(t, srv, "", `{"jsonrpc":"2.0","id":2,"method":"initialize"}`))
	if r.Result.ProtocolVersion != defaultProtocolVersion {
		t.Fatalf("protocolVersion = %q, want default %q", r.Result.ProtocolVersion, defaultProtocolVersion)
	}
}

func TestToolsList(t *testing.T) {
	_, srv := newServer(t, "", JSON)
	r := decode(t, post(t, srv, "", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))

	var names []string
	for _, tl := range r.Result.Tools {
		names = append(names, tl.Name)
		if tl.Description == "" || tl.InputSchema["type"] != "object" {
			t.Fatalf("tool %+v: want a description and an object input schema", tl)
		}
	}
	want := []string{"ping", "crm_read", "crm_delete", "web_fetch", "email_send", "debug_dump"}
	if !slices.Equal(names, want) {
		t.Fatalf("tools = %v, want %v", names, want)
	}
}

func TestToolsCall(t *testing.T) {
	_, srv := newServer(t, "", JSON)
	tests := []struct {
		name     string
		params   string
		wantText string // substring of the result text; "" when a JSON-RPC error is expected
		wantErr  bool   // result isError
		wantCode int    // JSON-RPC error code, 0 for none
	}{
		{"echo", `{"name":"crm_read","arguments":{"customer_id":"42"}}`, `crm_read called with {"customer_id":"42"}`, false, 0},
		{"fail", `{"name":"email_send","arguments":{"to":"x@example.com","fail":true}}`, `"to":"x@example.com"`, true, 0},
		{"unknown tool", `{"name":"rm_rf","arguments":{}}`, "", false, codeInvalidParams},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := decode(t, post(t, srv, "", `{"jsonrpc":"2.0","id":"a","method":"tools/call","params":`+tc.params+`}`))
			if tc.wantCode != 0 {
				if r.Error == nil || r.Error.Code != tc.wantCode {
					t.Fatalf("error = %+v, want code %d", r.Error, tc.wantCode)
				}
				return
			}
			if r.Error != nil {
				t.Fatalf("error = %+v, want a result", r.Error)
			}
			if len(r.Result.Content) != 1 || !strings.Contains(r.Result.Content[0].Text, tc.wantText) {
				t.Fatalf("content = %+v, want one text containing %s", r.Result.Content, tc.wantText)
			}
			if r.Result.IsError != tc.wantErr {
				t.Fatalf("isError = %v, want %v", r.Result.IsError, tc.wantErr)
			}
		})
	}
}

func TestUnknownMethod(t *testing.T) {
	_, srv := newServer(t, "", JSON)
	r := decode(t, post(t, srv, "", `{"jsonrpc":"2.0","id":7,"method":"resources/list"}`))
	if r.Error == nil || r.Error.Code != codeMethodNotFound {
		t.Fatalf("error = %+v, want code %d", r.Error, codeMethodNotFound)
	}
	if string(r.ID) != "7" {
		t.Fatalf("id = %s, want 7", r.ID)
	}
}

func TestNotification(t *testing.T) {
	_, srv := newServer(t, "", JSON)
	for _, method := range []string{"notifications/initialized", "notifications/cancelled"} {
		resp := post(t, srv, "", `{"jsonrpc":"2.0","method":"`+method+`"}`)
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if resp.StatusCode != http.StatusAccepted || len(body) != 0 {
			t.Fatalf("%s: status %d body %q, want 202 and empty body", method, resp.StatusCode, body)
		}
	}
}

func TestSSE(t *testing.T) {
	_, srv := newServer(t, "", SSE)
	resp := post(t, srv, "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"web_fetch","arguments":{"url":"https://example.com"}}}`)
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}

	events := strings.Split(strings.TrimSuffix(string(body), "\n\n"), "\n\n")
	if len(events) != 1 {
		t.Fatalf("body %q: got %d events, want 1", body, len(events))
	}
	event, data, ok := strings.Cut(events[0], "\n")
	if !ok || event != "event: message" || !strings.HasPrefix(data, "data: ") {
		t.Fatalf("event %q: want an \"event: message\" line then one data line", events[0])
	}
	var r reply
	if err := json.Unmarshal([]byte(strings.TrimPrefix(data, "data: ")), &r); err != nil {
		t.Fatalf("decode event data: %v", err)
	}
	if len(r.Result.Content) != 1 || !strings.Contains(r.Result.Content[0].Text, "https://example.com") {
		t.Fatalf("content = %+v, want the echoed url", r.Result.Content)
	}
}

func TestToken(t *testing.T) {
	s, srv := newServer(t, "tok_up", JSON)
	const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	tests := []struct {
		auth string
		want int
	}{
		{"", http.StatusUnauthorized},
		{"Bearer wrong", http.StatusUnauthorized},
		{"Bearer tok_up", http.StatusOK},
	}
	for _, tc := range tests {
		resp := post(t, srv, tc.auth, ping)
		if resp.StatusCode != tc.want {
			t.Fatalf("Authorization %q: status %d, want %d", tc.auth, resp.StatusCode, tc.want)
		}
		if tc.want == http.StatusUnauthorized {
			var e struct{ Error string }
			if err := json.NewDecoder(resp.Body).Decode(&e); err != nil || e.Error == "" {
				t.Fatalf("401 body: want {\"error\": ...}, decode err %v", err)
			}
		}
		if got := s.LastAuthorization(); got != tc.auth {
			t.Fatalf("LastAuthorization = %q, want %q", got, tc.auth)
		}
	}
}
