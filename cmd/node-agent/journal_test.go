package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

// Whole-agent tests need the real state journal before enrollment, heartbeats,
// qualification, relay workers or bucket checks can run. Exercise them with
// go test -race -count=1 -v ./cmd/node-agent on Linux with openat2 enabled.
// A missing or blocked syscall on Linux must fail the test. On other platforms
// verify the command refuses before creating a lock or an identity, then mark
// the unexercised Linux behavior explicitly.
func requireAgentJournal(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "linux" {
		return
	}
	dir := t.TempDir()
	cfg := nodeclient.Config{
		ServerURL:      "https://127.0.0.1",
		ServerCAFile:   filepath.Join(dir, "server.pem"),
		NodeCAFile:     filepath.Join(dir, "node.pem"),
		TicketFile:     filepath.Join(dir, "ticket"),
		StateDirectory: filepath.Join(dir, "state"),
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "node.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	const want = "journal directories require Linux openat2"
	if err = run([]string{"run", "--ensure-enrolled", "--config", path}); err == nil || err.Error() != want {
		t.Fatalf("agent startup: %v, want %q", err, want)
	}
	entries, err := os.ReadDir(cfg.StateDirectory)
	if err != nil || len(entries) != 0 {
		t.Fatalf("expected empty state directory after journal refusal, got %v, %v", entries, err)
	}
	t.Skip("verified journal refusal; full agent startup requires Linux openat2")
}
