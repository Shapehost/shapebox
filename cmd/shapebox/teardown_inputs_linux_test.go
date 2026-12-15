//go:build linux

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeteardown"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// Only the protected input reader runs. No installed state or source files
// named by this sealed synthetic plan are needed.
func teardownInputPlan(t *testing.T) []byte {
	t.Helper()
	agent := installer.Artifact{Kind: "node-agent", Path: "/opt/source/node-agent", SHA256: strings.Repeat("a", 64)}
	cfg := serviceinstall.Config{
		Installer: installer.Config{
			DataDir: "/var/lib/test-service-data", Artifacts: []installer.Artifact{agent},
			MinMemoryBytes: 1, MinDiskBytes: 1, NodeConfigFile: "/etc/source/node.json",
		},
		HelperPreflightFile: "/etc/source/preflight.json",
	}
	at := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	plan := serviceinstall.SealPlan(serviceinstall.Plan{
		Version: 1, CreatedAt: at, Config: cfg, Agent: agent,
		Account:         serviceinstall.Account{Name: "shapebox", UID: serviceinstall.UID, GID: serviceinstall.GID, Home: "/nonexistent", Shell: "/usr/sbin/nologin"},
		NodeConfig:      serviceinstall.Pin{Path: cfg.Installer.NodeConfigFile, SHA256: strings.Repeat("b", 64)},
		ServerCA:        serviceinstall.Pin{Path: "/etc/source/server.pem", SHA256: strings.Repeat("c", 64)},
		NodeCA:          serviceinstall.Pin{Path: "/etc/source/node.pem", SHA256: strings.Repeat("d", 64)},
		HelperPreflight: serviceinstall.Pin{Path: cfg.HelperPreflightFile, SHA256: strings.Repeat("e", 64)},
		Snapshot: installer.Snapshot{
			Status: "PreflightPassed", ObservedAt: at, DataDir: cfg.Installer.DataDir,
			MachineIDHash: strings.Repeat("f", 64), MountID: "42", DataInode: 12,
			Artifacts: []installer.ArtifactObservation{{Kind: agent.Kind, Path: agent.Path, SHA256: agent.SHA256, SizeBytes: 10}},
		},
	})
	b, err := json.Marshal(plan)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func TestTeardownInputsPinnedInventory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected files require UID 0 in a disposable Linux container")
	}
	// The protected reader rejects writable ancestors, including /tmp.
	dir, err := os.MkdirTemp("/run", "shapebox-teardown-inputs-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	plan := teardownInputPlan(t)
	planPath := filepath.Join(dir, "plan.json")
	if err := os.WriteFile(planPath, plan, 0600); err != nil {
		t.Fatal(err)
	}
	requestPath := filepath.Join(dir, "request.json")
	const valid = " { \"NodeID\": \"node-a\", \"Root\": {\"version\": 1} }\n"
	const malformed = "invalid inventory request"
	for _, tc := range []struct {
		name, body, wantError string
	}{
		{"exact_bytes", valid, ""},
		{"extra_whitespace_with_original_pin", valid + " ", "inventory request unreadable or pin mismatch"},
		{"duplicate", `{"NodeID":"node-a","NodeID":"node-b"}`, malformed},
		{"escaped_duplicate", `{"NodeID":"node-a","Node\u0049D":"node-b"}`, malformed},
		{"nested_duplicate", `{"Root":{"version":1,"version":2}}`, malformed},
		{"invalid_utf8", "{\"NodeID\":\"node-\xff\"}", malformed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(requestPath, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			// Even malformed requests have a matching file pin. Their
			// refusal must come from decoding, not the digest check.
			pinned := tc.body
			if tc.wantError != malformed {
				pinned = valid
			}
			pin := fmt.Sprintf("%x", sha256.Sum256([]byte(pinned)))
			var env nodeteardown.Environment
			var reason, path string
			in, err := teardownInputs(planPath, requestPath, pin, "", &env, &reason, &path)
			if in.InstallPlanFileSHA256 != fmt.Sprintf("%x", sha256.Sum256(plan)) {
				t.Fatalf("install plan not accepted with exact file digest: %s %v", reason, err)
			}
			if tc.wantError != "" {
				if err == nil || err.Error() != tc.wantError || reason != nodeteardown.RefusalInventoryRequestShape || path != requestPath {
					t.Fatalf("unexpected refusal: %q %q %v", reason, path, err)
				}
				if env.InventoryRequest != nil || env.InventoryRequestSHA256 != "" {
					t.Fatal("refusal exposed inventory input")
				}
				return
			}
			if err != nil || reason != "" || path != "" {
				t.Fatalf("valid inventory refused: %q %q %v", reason, path, err)
			}
			if q := env.InventoryRequest; q == nil || q.NodeID != "node-a" || q.Root.Version != 1 || env.InventoryRequestSHA256 != pin {
				t.Fatal("missing decoded request or exact file pin")
			}
		})
	}
}
