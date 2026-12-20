package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
)

// forward sends r to the upstream and copies the reply back. Without edit
// the reply streams through untouched, flushed as it arrives. With edit, a
// 2xx reply is read whole and the JSON-RPC response in it, in either
// encoding, is replaced by what edit returns before anything reaches the
// caller; a non-2xx reply, an unreachable upstream or an error from edit
// answers 502 with a readable error.
//
// ponytail: an edited reply is buffered, so progress notifications of long
// tool calls arrive late and a large result is held in memory; stream-rewrite
// when a real tool needs it.
func (g *Guard) forward(w http.ResponseWriter, r *http.Request, edit func(msg []byte) ([]byte, error)) {
	p := &httputil.ReverseProxy{
		Rewrite:       g.rewrite,
		FlushInterval: -1, // GET streams reach the caller event by event
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("%s /mcp: upstream: %v", r.Method, err)
			writeError(w, http.StatusBadGateway, "upstream: "+err.Error())
		},
	}
	if edit != nil {
		p.ModifyResponse = func(resp *http.Response) error { return editBody(resp, edit) }
	}
	p.ServeHTTP(w, r)
}

// rewrite points an outgoing request at the upstream. Every other header
// passes through (Mcp-Session-Id, MCP-Protocol-Version, Accept and
// Last-Event-ID among them); ReverseProxy drops the hop-by-hop ones.
func (g *Guard) rewrite(pr *httputil.ProxyRequest) {
	target := *g.upstream
	target.RawQuery = pr.In.URL.RawQuery
	pr.Out.URL = &target
	pr.Out.Host = ""
	// A10: the caller's token never goes upstream.
	pr.Out.Header.Del("Authorization")
	if g.upstreamToken != "" {
		pr.Out.Header.Set("Authorization", "Bearer "+g.upstreamToken)
	}
	// The guard must read replies. Without this header the transport asks
	// for gzip itself and unpacks it.
	pr.Out.Header.Del("Accept-Encoding")
	// No protocol upgrade: a tunnel would carry calls the guard cannot see.
	pr.Out.Header.Del("Upgrade")
	pr.Out.Header.Del("Connection")
}

// editBody replaces the JSON-RPC response in a 2xx reply with what edit
// makes of it.
func editBody(resp *http.Response, edit func(msg []byte) ([]byte, error)) error {
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("answered %s", resp.Status)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read reply: %w", err)
	}
	// An unparsable Content-Type is read as JSON, which then fails: never guessed past.
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if mediaType == "text/event-stream" {
		body, err = editSSE(body, edit)
	} else {
		body, err = edit(body)
	}
	if err != nil {
		return fmt.Errorf("read reply: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	return nil
}

// editSSE returns an event stream in which the data of the first event that
// carries a JSON-RPC response is replaced by what edit makes of it. Other
// events, comments and the other fields of that event are kept; line endings
// become \n and an event's data lines follow its other fields. It fails when
// no event carries a response.
func editSSE(body []byte, edit func(msg []byte) ([]byte, error)) ([]byte, error) {
	text := strings.ReplaceAll(strings.ReplaceAll(string(body), "\r\n", "\n"), "\r", "\n")
	var out bytes.Buffer
	var fields, data []string // of the event being read
	found := false
	// The extra line ends a last event that the stream did not end.
	for _, line := range strings.Split(text+"\n", "\n") {
		if d, ok := strings.CutPrefix(line, "data:"); ok {
			data = append(data, strings.TrimPrefix(d, " "))
			continue
		}
		if line != "" {
			fields = append(fields, line)
			continue
		}
		if len(fields)+len(data) == 0 {
			continue // blank lines between events
		}
		if msg := []byte(strings.Join(data, "\n")); !found && isResponse(msg) {
			edited, err := edit(msg)
			if err != nil {
				return nil, err
			}
			data, found = strings.Split(string(edited), "\n"), true
		}
		for _, f := range fields {
			out.WriteString(f + "\n")
		}
		for _, d := range data {
			out.WriteString("data: " + d + "\n")
		}
		out.WriteString("\n")
		fields, data = nil, nil
	}
	if !found {
		return nil, errors.New("no event carries a JSON-RPC response")
	}
	return out.Bytes(), nil
}

// response is the part of a JSON-RPC response the guard reads.
type response struct {
	Result json.RawMessage `json:"result"`
	Error  any             `json:"error"` // nil when absent or null
}

// isResponse reports whether msg is a JSON-RPC response: an object with a
// result or an error.
func isResponse(msg []byte) bool {
	var m response
	return json.Unmarshal(msg, &m) == nil && (m.Result != nil || m.Error != nil)
}

// outcome reads the reply to a tools/call: the size of its result, and
// whether the call failed (a JSON-RPC error, or a result with isError true).
func outcome(msg []byte) (int, bool, error) {
	var m response
	if err := json.Unmarshal(msg, &m); err != nil {
		return 0, false, fmt.Errorf("tools/call reply is not a JSON-RPC response: %w", err)
	}
	if m.Error != nil {
		return 0, true, nil
	}
	var result struct {
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(m.Result, &result); err != nil {
		return 0, false, fmt.Errorf("tools/call reply has no readable result: %w", err)
	}
	return len(m.Result), result.IsError, nil
}

// filterTools removes from a tools/list response the tools that allowed
// rejects. Every other field, of the result and of each kept tool, is kept.
// A response without a result (an error) passes unchanged.
func filterTools(msg []byte, allowed func(tool string) bool) ([]byte, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(msg, &m); err != nil {
		return nil, fmt.Errorf("tools/list reply is not a JSON object: %w", err)
	}
	if _, ok := m["result"]; !ok {
		return msg, nil
	}
	var result map[string]json.RawMessage
	var tools []json.RawMessage
	if err := json.Unmarshal(m["result"], &result); err != nil {
		return nil, fmt.Errorf("tools/list result is not an object: %w", err)
	}
	if err := json.Unmarshal(result["tools"], &tools); err != nil {
		return nil, fmt.Errorf("tools/list result has no list of tools: %w", err)
	}
	kept := []json.RawMessage{}
	for _, t := range tools {
		var tool struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(t, &tool); err != nil {
			return nil, fmt.Errorf("tools/list holds a tool that is not an object: %w", err)
		}
		if allowed(tool.Name) {
			kept = append(kept, t)
		}
	}
	// Marshalling cannot fail: every value was just decoded from JSON.
	result["tools"], _ = json.Marshal(kept)
	m["result"], _ = json.Marshal(result)
	out, _ := json.Marshal(m)
	return out, nil
}
