package guard

import (
	"encoding/json"
	"testing"
)

func TestEditSSE(t *testing.T) {
	const edited = `{"id":1,"result":"edited"}`
	tests := []struct {
		name     string
		in       string
		wantSeen string // what edit got
		want     string // "" when editSSE must fail
	}{
		{
			name:     "one message event, as the mock sends",
			in:       "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n\n",
			wantSeen: `{"jsonrpc":"2.0","id":1,"result":{}}`,
			want:     "event: message\ndata: " + edited + "\n\n",
		},
		{
			name:     "CRLF line endings, no space after the colon",
			in:       "event: message\r\ndata:{\"id\":1,\"result\":{}}\r\n\r\n",
			wantSeen: `{"id":1,"result":{}}`,
			want:     "event: message\ndata: " + edited + "\n\n",
		},
		{
			name:     "comment and notification first, error response with an id field",
			in:       ": hi\n\nevent: message\ndata: {\"method\":\"notifications/progress\"}\n\nid: 7\nevent: message\ndata: {\"id\":1,\"error\":{\"code\":-32601}}\n\n",
			wantSeen: `{"id":1,"error":{"code":-32601}}`,
			want:     ": hi\n\nevent: message\ndata: {\"method\":\"notifications/progress\"}\n\nid: 7\nevent: message\ndata: " + edited + "\n\n",
		},
		{
			name:     "data over two lines",
			in:       "data: {\"id\":1,\ndata: \"result\":{}}\n\n",
			wantSeen: "{\"id\":1,\n\"result\":{}}",
			want:     "data: " + edited + "\n\n",
		},
		{
			name:     "last event not ended by a blank line",
			in:       "data: {\"id\":1,\"result\":{}}",
			wantSeen: `{"id":1,"result":{}}`,
			want:     "data: " + edited + "\n\n",
		},
		{
			name:     "only the first response is edited",
			in:       "data: {\"id\":1,\"result\":1}\n\ndata: {\"id\":2,\"result\":2}\n\n",
			wantSeen: `{"id":1,"result":1}`,
			want:     "data: " + edited + "\n\ndata: {\"id\":2,\"result\":2}\n\n",
		},
		{
			name: "no response",
			in:   "event: message\ndata: {\"method\":\"ping\"}\n\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var seen string
			got, err := editSSE([]byte(tt.in), func(msg []byte) ([]byte, error) {
				seen = string(msg)
				return []byte(edited), nil
			})
			if tt.want == "" {
				if err == nil {
					t.Fatalf("editSSE = %q, want an error", got)
				}
				return
			}
			if err != nil || string(got) != tt.want || seen != tt.wantSeen {
				t.Fatalf("editSSE = %q, %v, edit saw %q\nwant %q, edit seeing %q", got, err, seen, tt.want, tt.wantSeen)
			}
		})
	}
}

func TestFilterTools(t *testing.T) {
	onlyPing := func(tool string) bool { return tool == "ping" }
	tests := []struct {
		name string
		in   string
		want string // "" when filterTools must fail
	}{
		{
			name: "keeps every field of kept tools and of the result",
			in:   `{"jsonrpc":"2.0","id":"a","result":{"tools":[{"name":"ping","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}},{"name":"debug_dump"}],"nextCursor":"c2","_meta":{"x":1}}}`,
			want: `{"jsonrpc":"2.0","id":"a","result":{"tools":[{"name":"ping","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}],"nextCursor":"c2","_meta":{"x":1}}}`,
		},
		{
			name: "nothing allowed leaves an empty list",
			in:   `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"crm_read"}]}}`,
			want: `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`,
		},
		{
			name: "an error passes unchanged",
			in:   `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no"}}`,
			want: `{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"no"}}`,
		},
		{name: "not JSON", in: `{"jsonrpc":`},
		{name: "result without tools", in: `{"jsonrpc":"2.0","id":1,"result":{}}`},
		{name: "a tool that is not an object", in: `{"jsonrpc":"2.0","id":1,"result":{"tools":["ping"]}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := filterTools([]byte(tt.in), onlyPing)
			if tt.want == "" {
				if err == nil {
					t.Fatalf("filterTools = %s, want an error", got)
				}
				return
			}
			if err != nil || canon(t, string(got)) != canon(t, tt.want) {
				t.Fatalf("filterTools = %s, %v\nwant %s", got, err, tt.want)
			}
		})
	}
}

func TestOutcome(t *testing.T) {
	tests := []struct {
		name       string
		in         string
		wantSize   int
		wantFailed bool
		wantErr    bool
	}{
		{name: "result", in: `{"id":1,"result":{"content":[]}}`, wantSize: len(`{"content":[]}`)},
		{name: "result with isError", in: `{"id":1,"result":{"isError":true}}`, wantSize: len(`{"isError":true}`), wantFailed: true},
		{name: "JSON-RPC error", in: `{"id":1,"error":{"code":-32602,"message":"unknown tool"}}`, wantFailed: true},
		{name: "null error and a result", in: `{"id":1,"error":null,"result":{}}`, wantSize: 2},
		{name: "neither", in: `{"id":1}`, wantErr: true},
		{name: "not JSON", in: `event: message`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			size, failed, err := outcome([]byte(tt.in))
			if (err != nil) != tt.wantErr || size != tt.wantSize || failed != tt.wantFailed {
				t.Fatalf("outcome = %d, %v, %v; want %d, %v, error %v", size, failed, err, tt.wantSize, tt.wantFailed, tt.wantErr)
			}
		})
	}
}

// canon returns s re-encoded with sorted keys, so that equal JSON compares equal.
func canon(t *testing.T, s string) string {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatalf("canon %s: %v", s, err)
	}
	out, _ := json.Marshal(v) // cannot fail: v was just decoded
	return string(out)
}
