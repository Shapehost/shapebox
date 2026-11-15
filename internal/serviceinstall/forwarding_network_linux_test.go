//go:build linux

package serviceinstall

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Exercise the actual typed pool-history reader from the forwarding walker.
// Filename suffixes and a matching release stub never establish a valid drain.
func TestForwardingDrainNetworkPhaseHistory(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	tests := []struct {
		name   string
		phases []string
		bad    string
		pass   bool
	}{
		{"empty", nil, "", true},
		{"ordinary-released", []string{"intent", "active", "released"}, "", true},
		{"staged-released", []string{"intent", "staged", "released"}, "", true},
		{"uncertain-activation-drained", []string{"intent", "staged", "activation-intent", "released"}, "", true},
		{"activated-released", []string{"intent", "staged", "activation-intent", "active", "released"}, "", true},
		{"intent-held", []string{"intent"}, "", false},
		{"staged-held", []string{"intent", "staged"}, "", false},
		{"activation-uncertain", []string{"intent", "staged", "activation-intent"}, "", false},
		{"active-held", []string{"intent", "staged", "activation-intent", "active"}, "", false},
		{"missing-stage", []string{"intent", "activation-intent", "active", "released"}, "", false},
		{"missing-activation-intent", []string{"intent", "staged", "active", "released"}, "", false},
		{"orphan-stage", []string{"staged", "released"}, "", false},
		{"foreign-stage", []string{"intent", "staged", "released"}, "foreign", false},
		{"malformed-stage", []string{"intent", "staged", "released"}, "malformed", false},
		{"symlink-stage", []string{"intent", "staged", "released"}, "symlink", false},
		{"extra-payload", []string{"intent", "active", "released"}, "payload", false},
		{"unknown-phase", []string{"intent", "active", "released", "future"}, "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, e := os.MkdirTemp("/run", "agents-cloud-network-drain-")
			if e != nil {
				t.Fatal(e)
			}
			defer os.RemoveAll(root)
			dir := filepath.Join(root, "persistent-network")
			if e = os.Mkdir(dir, 0700); e != nil {
				t.Fatal(e)
			}
			id := strings.Repeat("a", 32)
			base := map[string]any{"version": 1, "id": id, "namespace": "ac-persistent-" + id, "slot": 1, "owner": strings.Repeat("b", 64), "uplink": "eth0", "created_at": "2026-11-15T10:00:00Z"}
			stagedLineage := false
			for _, phase := range tt.phases {
				if phase == "staged" || phase == "activation-intent" {
					stagedLineage = true
				}
			}
			for _, phase := range tt.phases {
				claim := map[string]any{}
				for k, v := range base {
					claim[k] = v
				}
				if phase != "intent" {
					claim["host_policy_sha256"] = strings.Repeat("c", 64)
					claim["namespace_policy_sha256"] = strings.Repeat("d", 64)
					claim["host_ifindex"] = 42
					if stagedLineage {
						claim["inner_ifindex"] = 43
						claim["tap_ifindex"] = 44
						claim["namespace_device"] = 5
						claim["namespace_inode"] = 6
					}
				}
				if phase == "staged" && tt.bad == "foreign" {
					claim["owner"] = strings.Repeat("e", 64)
				}
				raw, e := json.Marshal(claim)
				if e != nil {
					t.Fatal(e)
				}
				path := filepath.Join(dir, id+"."+phase+".json")
				if phase == "staged" && tt.bad == "malformed" {
					raw = []byte(`{"version":1}`)
				}
				if phase == "staged" && tt.bad == "symlink" {
					e = os.Symlink(filepath.Join(dir, id+".released.json"), path)
				} else {
					e = os.WriteFile(path, raw, 0600)
				}
				if e != nil {
					t.Fatal(e)
				}
			}
			if tt.bad == "payload" {
				if e = os.WriteFile(filepath.Join(dir, "payload.bin"), []byte("unowned"), 0600); e != nil {
					t.Fatal(e)
				}
			}
			e = drainedWorkspace(context.Background(), root)
			if (e == nil) != tt.pass {
				t.Fatalf("drain accepted=%v, want %v: %v", e == nil, tt.pass, e)
			}
		})
	}
}
