package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// killPrefix is the Consul KV prefix of the kill-switch keys. A key's
// presence disables what it names; its value is ignored.
const killPrefix = "mcpguard/disabled/"

// consulWait is how long one blocking query may wait for a change.
const consulWait = 30 * time.Second

// retryDelay is the pause after a failed read of Consul.
const retryDelay = time.Second

// killState is what the kill switch says. The zero value means "never read",
// which refuses every request (P4).
type killState struct {
	known    bool            // read from Consul at least once
	upstream bool            // mcpguard/disabled/upstream exists
	users    map[string]bool // names that have a mcpguard/disabled/user/<name> key
}

// refusal returns the HTTP status and message that refuse a request from
// user, or 0 when the kill switch lets it through.
func (k killState) refusal(user string) (int, string) {
	switch {
	case !k.known:
		return http.StatusServiceUnavailable, "kill-switch state has not been read from Consul yet"
	case k.upstream:
		return http.StatusForbidden, "the upstream is disabled by the kill switch"
	case k.users[user]:
		return http.StatusForbidden, "user " + user + " is disabled by the kill switch"
	}
	return 0, ""
}

// Watch keeps the guard's kill-switch state in step with Consul until ctx is
// done. Run it once, next to the server. Each successful read replaces the
// whole state; while Consul cannot be read the last state stays in force,
// and the failure is logged once per streak.
func (g *Guard) Watch(ctx context.Context) {
	var index uint64
	failing := false
	for ctx.Err() == nil {
		st, next, err := g.readKill(ctx, index)
		if err != nil {
			if ctx.Err() == nil && !failing {
				log.Printf("kill switch: %v; retrying every %v", err, retryDelay)
			}
			failing = true
			// Consul may come back restarted, its index started over: waiting
			// on the old one would hide every change until the wait ran out.
			index = 0
			select {
			case <-ctx.Done():
			case <-time.After(retryDelay):
			}
			continue
		}
		if failing {
			log.Printf("kill switch: Consul answers again")
		}
		failing = false
		g.mu.Lock()
		g.kill = st
		g.mu.Unlock()
		// An index that went backwards means Consul started over; so does the watch.
		if next < index {
			next = 0
		}
		index = next
	}
}

// readKill does one blocking query for the kill-switch keys. It returns when
// they changed after index, or when Consul's wait is over, with the state
// and the index to wait on next.
func (g *Guard) readKill(ctx context.Context, index uint64) (killState, uint64, error) {
	// Consul may answer up to wait/16 late, so the request gets a margin (G6).
	ctx, cancel := context.WithTimeout(ctx, consulWait+10*time.Second)
	defer cancel()
	u := fmt.Sprintf("%s/v1/kv/%s?recurse=true&index=%d&wait=%s", g.consul, killPrefix, index, consulWait)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return killState{}, 0, fmt.Errorf("build Consul request: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return killState{}, 0, fmt.Errorf("read Consul: %w", err)
	}
	defer resp.Body.Close() // read-only: a close error loses nothing
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return killState{}, 0, fmt.Errorf("read Consul: answered %s", resp.Status)
	}
	next, err := strconv.ParseUint(resp.Header.Get("X-Consul-Index"), 10, 64)
	if err != nil {
		return killState{}, 0, fmt.Errorf("read Consul: no valid X-Consul-Index: %w", err)
	}
	st := killState{known: true, users: map[string]bool{}}
	if resp.StatusCode == http.StatusNotFound {
		return st, next, nil // no keys: nothing is disabled
	}
	var keys []struct {
		Key string `json:"Key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&keys); err != nil {
		return killState{}, 0, fmt.Errorf("read Consul: decode keys: %w", err)
	}
	for _, k := range keys {
		name := strings.TrimPrefix(k.Key, killPrefix)
		if name == "upstream" {
			st.upstream = true
		}
		if user, ok := strings.CutPrefix(name, "user/"); ok {
			st.users[user] = true
		}
	}
	return st, next, nil
}
