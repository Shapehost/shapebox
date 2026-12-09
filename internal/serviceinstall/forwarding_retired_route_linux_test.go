//go:build linux

package serviceinstall

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// TestDrainVerifierAcceptsEveryFleetRouteRetirementMidpoint: a retired route
// fleet/<owner>/retired-routes/<op>.json passes the drain verifier exactly
// like its live route (docs/fleet-route-retention.md R18): in T0, T1 and T2
// when the operation is terminal, and never when it is not, when it names
// another owner or another operation, or when it is an owner route.
func TestDrainVerifierAcceptsEveryFleetRouteRetirementMidpoint(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	for _, change := range []string{"T0", "T1", "T2", "not_terminal", "foreign_owner", "renamed", "owner_route", "other_command"} {
		t.Run(change, func(t *testing.T) {
			dir, e := os.MkdirTemp("/run", "agents-cloud-retired-route-drain-")
			if e != nil {
				t.Fatal(e)
			}
			defer os.RemoveAll(dir)
			owner, op := strings.Repeat("a", 32), strings.Repeat("b", 32)
			fleet := filepath.Join(dir, "fleet")
			persistent := filepath.Join(fleet, owner, "persistent")
			retired := filepath.Join(fleet, owner, hostruntime.FleetRetiredRouteFamily)
			for _, d := range []string{persistent, retired} {
				if e = os.MkdirAll(d, 0700); e != nil {
					t.Fatal(e)
				}
			}
			write := func(path string, v any) {
				t.Helper()
				b, e := json.Marshal(v)
				if e != nil {
					t.Fatal(e)
				}
				if e = os.WriteFile(path, b, 0600); e != nil {
					t.Fatal(e)
				}
			}
			sha := strings.Repeat("d", 64)
			now := time.Now().UTC()
			ended := now.Add(time.Minute)
			for _, id := range []string{owner, op} {
				stopped := hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: id, CommandSHA256: sha, ProfileSHA256: sha, State: "stopped", StartedAt: now.Add(-time.Minute), StoppedAt: &ended, Evidence: hostruntime.Evidence{CleanupVerified: true}}
				if !stopped.ValidObservation() {
					t.Fatal("invalid stopped fixture")
				}
				if id == op && change == "not_terminal" {
					continue
				}
				write(filepath.Join(persistent, id+".stopped.json"), stopped)
			}
			route := map[string]any{"version": 1, "owner": owner, "operation_id": op, "command_sha256": sha}
			write(filepath.Join(fleet, owner+".json"), map[string]any{"version": 1, "owner": owner, "operation_id": owner, "command_sha256": sha})
			copyPath := filepath.Join(retired, op+".json")
			switch change {
			case "T0":
				write(filepath.Join(fleet, op+".json"), route)
			case "T1":
				write(filepath.Join(fleet, op+".json"), route)
				write(copyPath, route)
			case "T2", "not_terminal":
				write(copyPath, route)
			case "foreign_owner":
				// The foreign owner is a drained owner that holds the same
				// terminal, so only the directory's owner binding refuses.
				foreign := strings.Repeat("c", 32)
				if e = os.MkdirAll(filepath.Join(fleet, foreign, "persistent"), 0700); e != nil {
					t.Fatal(e)
				}
				for _, id := range []string{foreign, op} {
					raw, e := os.ReadFile(filepath.Join(persistent, id+".stopped.json"))
					if id == foreign {
						raw, e = os.ReadFile(filepath.Join(persistent, owner+".stopped.json"))
						var s hostruntime.PersistentStatus
						if e == nil {
							e = json.Unmarshal(raw, &s)
						}
						s.OperationID = foreign
						raw, _ = json.Marshal(s)
					}
					if e != nil {
						t.Fatal(e)
					}
					if e = os.WriteFile(filepath.Join(fleet, foreign, "persistent", id+".stopped.json"), raw, 0600); e != nil {
						t.Fatal(e)
					}
				}
				write(filepath.Join(fleet, foreign+".json"), map[string]any{"version": 1, "owner": foreign, "operation_id": foreign, "command_sha256": sha})
				route["owner"] = foreign
				write(copyPath, route)
			case "renamed":
				write(filepath.Join(retired, strings.Repeat("e", 32)+".json"), route)
			case "owner_route":
				write(filepath.Join(retired, owner+".json"), map[string]any{"version": 1, "owner": owner, "operation_id": owner, "command_sha256": sha})
			case "other_command":
				route["command_sha256"] = strings.Repeat("e", 64)
				write(copyPath, route)
			}
			e = drainedWorkspace(context.Background(), dir)
			want := change == "T0" || change == "T1" || change == "T2"
			if (e == nil) != want {
				t.Fatalf("case %s accepted=%v (%v)", change, e == nil, e)
			}
		})
	}
}
