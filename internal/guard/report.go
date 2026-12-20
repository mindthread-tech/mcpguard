package guard

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"mindthread.at/mcpguard/internal/policy"
)

// timeLayout is how the report prints times.
const timeLayout = "2006-01-02 15:04:05 UTC"

// Report returns a plain-text summary of the tool calls since since: for
// each user the number of calls, the tools called, how many bytes of results
// came back, and every refused call with its reason.
func (s *Store) Report(ctx context.Context, since time.Time) (string, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT ts, user, tool, verdict, reason, result_bytes FROM calls WHERE ts >= ? ORDER BY user, ts`,
		unixSeconds(since))
	if err != nil {
		return "", fmt.Errorf("read audit log: %w", err)
	}
	defer rows.Close() // rows.Err below reports what matters

	type summary struct {
		calls, refused int
		bytes          int64
		tools          map[string]int // calls per tool
		refusals       []string       // one line per refused call
	}
	var users []string
	byUser := map[string]*summary{}
	for rows.Next() {
		var ts float64
		var user, tool, verdict, reason string
		var size int64
		if err := rows.Scan(&ts, &user, &tool, &verdict, &reason, &size); err != nil {
			return "", fmt.Errorf("read audit log: %w", err)
		}
		u := byUser[user]
		if u == nil {
			u = &summary{tools: map[string]int{}}
			byUser[user] = u
			users = append(users, user)
		}
		u.calls++
		u.tools[tool]++
		u.bytes += size
		if verdict != string(policy.VerdictAllow) {
			u.refused++
			at := time.Unix(0, int64(ts*1e9)).UTC().Format(timeLayout)
			u.refusals = append(u.refusals, fmt.Sprintf("  refused %s: %s (%s) %s\n", at, tool, verdict, reason))
		}
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("read audit log: %w", err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "mcpguard report: tool calls since %s\n", since.UTC().Format(timeLayout))
	if len(users) == 0 {
		b.WriteString("\nNo tool calls.\n")
	}
	for _, name := range users {
		u := byUser[name]
		fmt.Fprintf(&b, "\n%s: %d calls, %d refused, %d bytes of results came back\n", name, u.calls, u.refused, u.bytes)
		var tools []string
		for _, tool := range slices.Sorted(maps.Keys(u.tools)) {
			tools = append(tools, fmt.Sprintf("%s (%d)", tool, u.tools[tool]))
		}
		fmt.Fprintf(&b, "  tools: %s\n", strings.Join(tools, ", "))
		b.WriteString(strings.Join(u.refusals, ""))
	}
	return b.String(), nil
}
