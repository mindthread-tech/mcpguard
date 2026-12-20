package guard

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"time"

	"mindthread.at/mcpguard/internal/policy"
	_ "modernc.org/sqlite" // the pure-Go "sqlite" driver (L7)
)

// schema is the audit table of DESIGN.md section 4. Change it with ALTER
// lines after it, never by editing it (F7).
const schema = `
CREATE TABLE IF NOT EXISTS calls (
  id           TEXT PRIMARY KEY,   -- call_<random hex>
  ts           REAL    NOT NULL,   -- Unix seconds
  user         TEXT    NOT NULL,
  role         TEXT    NOT NULL,
  tool         TEXT    NOT NULL,
  args         TEXT    NOT NULL,   -- the call's arguments, JSON, as sent
  verdict      TEXT    NOT NULL,   -- allow | deny_tool | deny_flow | deny_disabled
  reason       TEXT    NOT NULL,   -- empty for allow
  result_bytes INTEGER NOT NULL,   -- size of the JSON-RPC result, 0 when not forwarded
  is_error     INTEGER NOT NULL,   -- 1 when the upstream result was an error
  duration_ms  INTEGER NOT NULL    -- upstream round trip, 0 when not forwarded
);`

// Store is the audit log, one SQLite file. Build it with Open.
type Store struct {
	db *sql.DB
}

// auditRow is one row of the calls table.
//
// ponytail: Args is stored unredacted; add redaction before real data flows through.
type auditRow struct {
	ID          string
	TS          float64 // Unix seconds
	User        string
	Role        string
	Tool        string
	Args        string // the call's arguments, JSON, as sent
	Verdict     policy.Verdict
	Reason      string // empty for allow
	ResultBytes int    // size of the JSON-RPC result, 0 when not forwarded
	IsError     bool   // the upstream's result was an error, or there was no readable result
	DurationMS  int64  // upstream round trip, 0 when not forwarded
}

// Open opens the audit log at path, creating the file and the table when
// they are missing.
func Open(ctx context.Context, path string) (*Store, error) {
	// busy_timeout: serve and report may use the file at the same time.
	// temp_store: the image has no /tmp for SQLite's temporary files.
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=temp_store(memory)")
	if err != nil {
		return nil, fmt.Errorf("open audit log %s: %w", path, err)
	}
	// SQLite has one writer at a time anyway; one connection queues the
	// guard's inserts instead of making them contend for the file lock.
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, schema); err != nil {
		db.Close() // the error below is the one worth reporting
		return nil, fmt.Errorf("create audit table in %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

// Close closes the audit log.
func (s *Store) Close() error {
	return s.db.Close()
}

// insert writes one audit row.
func (s *Store) insert(ctx context.Context, row auditRow) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO calls (id, ts, user, role, tool, args, verdict, reason, result_bytes, is_error, duration_ms)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		row.ID, row.TS, row.User, row.Role, row.Tool, row.Args, string(row.Verdict), row.Reason,
		row.ResultBytes, row.IsError, row.DurationMS)
	if err != nil {
		return fmt.Errorf("write audit row %s: %w", row.ID, err)
	}
	return nil
}

// unixSeconds is t as the audit log stores times (F3).
func unixSeconds(t time.Time) float64 {
	return float64(t.UnixNano()) / 1e9
}

// newID returns prefix followed by 16 random hex digits (F12).
func newID(prefix string) string {
	b := make([]byte, 8)
	rand.Read(b) // never fails: since Go 1.24 crypto/rand crashes the program instead
	return prefix + hex.EncodeToString(b)
}
