// Command mcpguard is the one mcpguard binary (L1):
//
//	mcpguard serve    run the guard proxy
//	mcpguard mock     run the fake upstream MCP server
//	mcpguard report   print a summary of the audit log
//
// Flags fall back to MCPGUARD_* environment variables (DESIGN.md section 5).
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mindthread.at/mcpguard/internal/guard"
	"mindthread.at/mcpguard/internal/mock"
	"mindthread.at/mcpguard/internal/policy"
)

const usage = "usage: mcpguard serve|mock|report [flags]; mcpguard <command> -h lists the flags"

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "serve":
		err = serve(ctx, args)
	case "mock":
		err = serveMock(ctx, args)
	case "report":
		err = report(ctx, args)
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		log.Fatalf("mcpguard %s: %v", os.Args[1], err)
	}
}

func serve(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", env("MCPGUARD_LISTEN", "127.0.0.1:8080"), "address to listen on")
	upstream := fs.String("upstream", env("MCPGUARD_UPSTREAM", ""), "URL of the upstream MCP endpoint, e.g. http://127.0.0.1:9101/mcp (required)")
	upstreamToken := fs.String("upstream-token", "", "bearer credential sent upstream; empty sends none (env MCPGUARD_UPSTREAM_TOKEN)")
	policyPath := fs.String("policy", env("MCPGUARD_POLICY", "policy.yaml"), "policy file")
	db := fs.String("db", env("MCPGUARD_DB", "audit.db"), "SQLite audit log")
	consul := fs.String("consul", env("MCPGUARD_CONSUL", ""), "Consul HTTP address, e.g. http://127.0.0.1:8500 (required)")
	fs.Parse(args) // ExitOnError: it exits instead of returning an error
	if *upstreamToken == "" {
		// Read after parsing, so that -h never prints the credential as a default (A10).
		*upstreamToken = os.Getenv("MCPGUARD_UPSTREAM_TOKEN")
	}
	if *upstream == "" || *consul == "" {
		return errors.New("--upstream and --consul are required (or MCPGUARD_UPSTREAM and MCPGUARD_CONSUL)")
	}

	pol, err := readPolicy(*policyPath)
	if err != nil {
		return err
	}
	store, err := guard.Open(ctx, *db)
	if err != nil {
		return err
	}
	defer store.Close() // every row is already committed
	g, err := guard.New(guard.Config{Policy: pol, Store: store, Upstream: *upstream, UpstreamToken: *upstreamToken, Consul: *consul})
	if err != nil {
		return err
	}
	go g.Watch(ctx) // stops with ctx (G3)
	log.Printf("serve: listening on %s, upstream %s, Consul %s", *listen, *upstream, *consul)
	return listenAndServe(ctx, *listen, g)
}

func serveMock(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("mock", flag.ExitOnError)
	listen := fs.String("listen", env("MCPGUARD_MOCK_LISTEN", "127.0.0.1:9001"), "address to listen on")
	token := fs.String("token", "", "bearer token the mock requires; empty requires none (env MCPGUARD_MOCK_TOKEN)")
	sse := fs.Bool("sse", false, "answer POSTs with text/event-stream instead of application/json")
	fs.Parse(args) // ExitOnError: it exits instead of returning an error
	if *token == "" {
		*token = os.Getenv("MCPGUARD_MOCK_TOKEN") // after parsing, so that -h never prints it
	}
	enc := mock.JSON
	if *sse {
		enc = mock.SSE
	}
	log.Printf("mock: listening on %s, answering in %s", *listen, enc)
	return listenAndServe(ctx, *listen, mock.New(*token, enc))
}

func report(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("report", flag.ExitOnError)
	db := fs.String("db", env("MCPGUARD_DB", "audit.db"), "SQLite audit log")
	since := fs.Duration("since", 168*time.Hour, "how far back to report")
	fs.Parse(args) // ExitOnError: it exits instead of returning an error
	// Open would create a missing file; a mistyped path must fail instead.
	if _, err := os.Stat(*db); err != nil {
		return err
	}
	store, err := guard.Open(ctx, *db)
	if err != nil {
		return err
	}
	defer store.Close() // read only: a close error loses nothing
	text, err := store.Report(ctx, time.Now().Add(-*since))
	if err != nil {
		return err
	}
	_, err = fmt.Print(text)
	return err
}

// readPolicy parses the policy file at path.
func readPolicy(path string) (*policy.Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close() // read only: a close error loses nothing
	pol, err := policy.Parse(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return pol, nil
}

// listenAndServe serves h on addr until ctx is done.
func listenAndServe(ctx context.Context, addr string, h http.Handler) error {
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	// Close, not Shutdown: a GET stream never ends by itself. Close's error
	// would only repeat why ListenAndServe returned.
	context.AfterFunc(ctx, func() { srv.Close() })
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// env returns the environment variable key, or def when it is unset (F9).
func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}
