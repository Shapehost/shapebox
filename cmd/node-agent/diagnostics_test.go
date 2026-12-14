package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
)

func TestNodeDiagnosticsRedactsSecretsAndReadsNoRecords(t *testing.T) {
	const sentinel = "SENTINEL-NODE-SECRET-0c7d"
	root := t.TempDir()
	state := filepath.Join(root, "state-"+sentinel)
	inbox := filepath.Join(state, "command-inbox")
	if err := os.MkdirAll(inbox, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inbox, strings.Repeat("a", 32)+".command.json"), []byte(`{"payload":"`+sentinel+`"}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := nodeclient.Config{ExpectedNodeID: strings.Repeat("e", 32), ServerURL: "https://" + strings.ToLower(sentinel) + ".example", ServerCAFile: "/" + sentinel + "/ca", NodeCAFile: "/" + sentinel + "/node-ca", TicketFile: "/" + sentinel + "/ticket", StateDirectory: state, HelperSocket: "/" + sentinel + "/helper.sock", LifecycleReconciliation: true, MetricsListen: "127.0.0.1:9465"}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "node.json")
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := nodeclient.LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	bundle := buildNodeBundle(loaded, time.Unix(0, 0), filepath.Join(root, "no-sysctl"), filepath.Join(root, "no-kvm"))
	out, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, leaked := range []string{sentinel, strings.ToLower(sentinel), strings.Repeat("e", 32), root} {
		if strings.Contains(s, leaked) {
			t.Fatalf("node diagnostics leaked %q: %s", leaked, s)
		}
	}
	inboxJSON := `"command_inbox":{"status":"ok","commands":1,"receipts":0}`
	if runtime.GOOS != "linux" {
		// Directory enumeration requires the same pinned journal as startup.
		inboxJSON = `"command_inbox":{"status":"unreadable","commands":0,"receipts":0}`
	}
	for _, want := range []string{`"component":"node-agent"`, `"metrics_listen":"127.0.0.1:9465"`, `"lifecycle_reconciliation":true`, `"state_directory_present":true`, `"helper_socket_present":false`, inboxJSON} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s in %s", want, s)
		}
	}
	if err = run([]string{"diagnostics"}); err == nil {
		t.Fatal("missing config accepted")
	}
	if err = run([]string{"diagnostics", "--config", filepath.Join(root, "absent-"+sentinel)}); err == nil || strings.Contains(err.Error(), sentinel) {
		t.Fatal("invalid configuration accepted or echoed", err)
	}
}
