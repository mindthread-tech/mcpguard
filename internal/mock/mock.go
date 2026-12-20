// Package mock provides a fake upstream MCP server, spoken as Streamable HTTP
// at POST /mcp, for the guard's tests and the demo.
//
// Its one invariant: it is stateless. Every reply is computed from the
// request alone; the only thing it keeps is the Authorization header of the
// last request, so a test can check what the guard sent upstream.
//
// Start one in a test:
//
//	up := mock.New("tok_upstream", mock.JSON) // "" requires no token; mock.SSE for event streams
//	srv := httptest.NewServer(up)
//	defer srv.Close() // the MCP endpoint is srv.URL + "/mcp"
package mock

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
)

// Encoding is how a Server encodes its JSON-RPC replies.
type Encoding string

const (
	// JSON answers each request with an application/json body.
	JSON Encoding = "json"
	// SSE answers each request with a text/event-stream body holding exactly
	// one "message" event.
	SSE Encoding = "sse"
)

// defaultProtocolVersion answers an initialize that names no version.
const defaultProtocolVersion = "2025-06-18"

// JSON-RPC error codes.
const (
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
)

// Server is a fake MCP server. It is an http.Handler serving POST /mcp.
type Server struct {
	token string
	enc   Encoding
	mux   *http.ServeMux

	mu       sync.Mutex
	lastAuth string
}

// New returns a Server that answers in enc (JSON or SSE). A non-empty token
// makes every request without "Authorization: Bearer <token>" get HTTP 401;
// an empty token requires none.
func New(token string, enc Encoding) *Server {
	s := &Server{token: token, enc: enc, mux: http.NewServeMux()}
	s.mux.HandleFunc("POST /mcp", s.handleMCP)
	return s
}

// ServeHTTP records the request's Authorization header, checks the token and
// answers the request.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	s.mu.Lock()
	s.lastAuth = auth
	s.mu.Unlock()
	if s.token != "" && subtle.ConstantTimeCompare([]byte(auth), []byte("Bearer "+s.token)) != 1 {
		writeError(w, http.StatusUnauthorized, "missing or wrong bearer token")
		return
	}
	s.mux.ServeHTTP(w, r)
}

// LastAuthorization returns the Authorization header of the last request the
// server received, rejected ones included, or "" if that request had none.
func (s *Server) LastAuthorization() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastAuth
}

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type tool struct {
	Name        string            `json:"name"`
	Description string            `json:"description"`
	InputSchema map[string]string `json:"inputSchema"`
}

type content struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type toolResult struct {
	Content []content `json:"content"`
	IsError bool      `json:"isError,omitempty"`
}

// tools is the fixed tool list. debug_dump is deliberately absent from
// policy.yaml, to prove deny-by-default.
func tools() []tool {
	object := map[string]string{"type": "object"}
	return []tool{
		{"ping", "Checks that the server answers.", object},
		{"crm_read", "Reads a customer record from the CRM (private data).", object},
		{"crm_delete", "Deletes a customer record from the CRM.", object},
		{"web_fetch", "Fetches a web page (untrusted content).", object},
		{"email_send", "Sends an email (external action).", object},
		{"debug_dump", "Dumps internal state.", object},
	}
}

func (s *Server) handleMCP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "read body: "+err.Error())
		return
	}
	var req request
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "body must be one JSON-RPC object: "+err.Error())
		return
	}
	if len(req.ID) == 0 { // a notification: nothing to answer
		w.WriteHeader(http.StatusAccepted)
		return
	}
	resp := response{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		w.Header().Set("Mcp-Session-Id", "mock_"+rand.Text())
		resp.Result, resp.Error = initialize(req.Params)
	case "ping":
		resp.Result = struct{}{}
	case "tools/list":
		resp.Result = map[string]any{"tools": tools()}
	case "tools/call":
		resp.Result, resp.Error = callTool(req.Params)
	default:
		resp.Error = &rpcError{Code: codeMethodNotFound, Message: "method not found: " + req.Method}
	}
	s.reply(w, resp)
}

func initialize(params json.RawMessage) (any, *rpcError) {
	var p struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if e := decodeParams(params, &p); e != nil {
		return nil, e
	}
	if p.ProtocolVersion == "" {
		p.ProtocolVersion = defaultProtocolVersion
	}
	return map[string]any{
		"protocolVersion": p.ProtocolVersion,
		"capabilities":    map[string]any{"tools": map[string]any{}},
		"serverInfo":      map[string]string{"name": "mcpguard-mock", "version": "0.1.0"},
	}, nil
}

func callTool(params json.RawMessage) (any, *rpcError) {
	var p struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if e := decodeParams(params, &p); e != nil {
		return nil, e
	}
	if !slices.ContainsFunc(tools(), func(t tool) bool { return t.Name == p.Name }) {
		return nil, &rpcError{Code: codeInvalidParams, Message: "unknown tool: " + p.Name}
	}
	args, _ := json.Marshal(p.Arguments) // cannot fail: the map was just decoded from JSON
	text := fmt.Sprintf("%s called with %s", p.Name, args)
	return toolResult{Content: []content{{Type: "text", Text: text}}, IsError: p.Arguments["fail"] == true}, nil
}

// decodeParams decodes params into v; absent params leave v at its zero value.
func decodeParams(params json.RawMessage, v any) *rpcError {
	if len(params) == 0 {
		return nil
	}
	if err := json.Unmarshal(params, v); err != nil {
		return &rpcError{Code: codeInvalidParams, Message: "invalid params: " + err.Error()}
	}
	return nil
}

// reply writes resp in the server's encoding. Write errors are not checked:
// they mean the client hung up, and there is no one left to tell.
func (s *Server) reply(w http.ResponseWriter, resp response) {
	body, _ := json.Marshal(resp) // cannot fail: every value is plain data
	if s.enc == SSE {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintf(w, "event: message\ndata: %s\n\n", body)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(body)
}

// writeError answers with an HTTP error as a JSON object (A8).
func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg}) // write error: the client hung up
}
