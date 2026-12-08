package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func nodeSnapshotFixture() (hostruntime.SnapshotCommand, hostruntime.SnapshotResult) {
	a := testAssignedCommand()
	h := strings.Repeat("a", 64)
	c := hostruntime.SnapshotCommand{Version: 1, Action: "create", OperationID: strings.Repeat("a", 32), SnapshotID: strings.Repeat("b", 32), ProjectID: "project", SourceMachineID: a.MachineID, SourceGeneration: 1, SourceAssignmentID: a.AssignmentID, SourceAssignmentEpoch: 1, SourceStartOperationID: a.OperationID, SourceStartCommandSHA256: a.SHA256(), DiskOwnerOperationID: a.OperationID, SourceNodeID: a.NodeID, SourceNodeGenerationSHA256: a.NodeGeneration, StopOperationID: strings.Repeat("c", 32), ShutdownEvidenceSHA256: h, QualifiedProfileSHA256: h, ArtifactPolicyID: "policy", KernelSHA256: h, RootFSSHA256: h, DataDiskSHA256: h, IssuedAt: time.Now().UTC()}
	m := hostruntime.SnapshotManifest{Version: 1, Command: c, Consistency: "offline", Durability: "local_ready", Root: hostruntime.SnapshotDisk{Bytes: 4096, SHA256: h}, Data: hostruntime.SnapshotDisk{Bytes: 4096, SHA256: h}, CreatedAt: time.Now().UTC()}
	r := hostruntime.SnapshotResult{Version: 1, OperationID: c.OperationID, CommandSHA256: c.SHA256(), SnapshotID: c.SnapshotID, State: "ready", Manifest: &m, ManifestSHA256: m.SHA256()}
	return c, r
}

func TestSnapshotHistoricalLookupCompletesWithoutNewAuthority(t *testing.T) {
	command, result := nodeSnapshotFixture()
	var completions atomic.Int32
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/nodes/snapshots/next":
			json.NewEncoder(w).Encode(map[string]any{"operation": machines.SnapshotOperation{OperationID: command.OperationID, SnapshotID: command.SnapshotID, NodeID: command.SourceNodeID, Action: command.Action, Command: command, CommandSHA256: command.SHA256(), RequestedAt: command.IssuedAt}})
		case "/v1/nodes/snapshots/complete":
			completions.Add(1)
			json.NewEncoder(w).Encode(map[string]any{"completion": machines.SnapshotCompletion{OperationID: command.OperationID, SnapshotID: command.SnapshotID, CommandSHA256: command.SHA256(), ManifestSHA256: result.ManifestSHA256, State: "ready", DiskReservationHeld: true, CompletedAt: time.Now().UTC()}, "replayed": true})
		default:
			t.Error("historical completion requested fresh authority", r.URL.Path)
			http.Error(w, "qualification changed", 409)
		}
	}))
	c := open()
	defer c.Close()
	c.cfg.HelperSocket = "/unused-test-helper"
	c.SetRuntimeSnapshotLookup(func(_ context.Context, _ string, got hostruntime.SnapshotCommand) (hostruntime.SnapshotResult, bool, error) {
		if got.SHA256() != command.SHA256() {
			t.Error("lookup identity changed")
		}
		return result, true, nil
	})
	c.SetRuntimeSnapshot(func(context.Context, string, hostruntime.SnapshotCommand, executiongrant.Grant) (hostruntime.SnapshotResult, error) {
		t.Error("historical lookup mutated runtime")
		return hostruntime.SnapshotResult{}, errors.New("unexpected mutation")
	})
	if err := c.ReconcileSnapshots(context.Background()); err != nil {
		t.Fatal(err)
	}
	if completions.Load() != 1 {
		t.Fatal("historical receipt not completed")
	}
}
func TestSnapshotRestartRecoversExactIntentOrSavedResult(t *testing.T) {
	for _, lostHelper := range []bool{false, true} {
		name := "lost_completion"
		if lostHelper {
			name = "lost_helper"
		}
		t.Run(name, func(t *testing.T) {
			command, result := nodeSnapshotFixture()
			if result.ValidateFor(command) != nil {
				t.Fatal("invalid fixture")
			}
			key, err := executiongrant.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			signer, err := executiongrant.NewSigner(key)
			if err != nil {
				t.Fatal(err)
			}
			var grants, helpers, completions atomic.Int32
			var dir string
			completion := machines.SnapshotCompletion{OperationID: command.OperationID, SnapshotID: command.SnapshotID, CommandSHA256: command.SHA256(), ManifestSHA256: result.ManifestSHA256, State: "ready", DiskReservationHeld: true, CompletedAt: time.Now().UTC()}
			open, stateDir := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/snapshots/next":
					json.NewEncoder(w).Encode(map[string]any{"operation": machines.SnapshotOperation{OperationID: command.OperationID, SnapshotID: command.SnapshotID, NodeID: command.SourceNodeID, Action: command.Action, Command: command, CommandSHA256: command.SHA256(), RequestedAt: command.IssuedAt}})
				case "/v1/nodes/snapshots/authorize":
					grants.Add(1)
					g, e := signer.SignSnapshot(executiongrant.SnapshotCreateScope, command.SHA256(), command.SourceNodeID, command.SourceNodeGenerationSHA256, command.OperationID, time.Now().UTC())
					if e != nil {
						t.Error(e)
					}
					json.NewEncoder(w).Encode(machines.SnapshotAuthorization{Grant: g})
				case "/v1/nodes/snapshots/complete":
					var received hostruntime.SnapshotResult
					if json.NewDecoder(r.Body).Decode(&received) != nil || received.ValidateFor(command) != nil {
						t.Error("bad result")
					}
					raw, e := readFileState(filepath.Join(dir, "snapshots", command.OperationID+".json"))
					var saved snapshotState
					if e != nil || json.Unmarshal(raw, &saved) != nil || saved.Result == nil {
						t.Error("completion before durable result")
					}
					if completions.Add(1) == 1 && !lostHelper {
						http.Error(w, "accepted; reply lost", 503)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"completion": completion, "replayed": true})
				default:
					http.NotFound(w, r)
				}
			}))
			dir = stateDir
			helper := func(_ context.Context, _ string, c hostruntime.SnapshotCommand, _ executiongrant.Grant) (hostruntime.SnapshotResult, error) {
				if c.SHA256() != command.SHA256() {
					t.Error("retry changed identity")
				}
				raw, e := readFileState(filepath.Join(dir, "snapshots", c.OperationID+".json"))
				var s snapshotState
				if e != nil || json.Unmarshal(raw, &s) != nil || !s.Intent {
					t.Error("helper before durable intent")
				}
				if helpers.Add(1) == 1 && lostHelper {
					return hostruntime.SnapshotResult{}, errors.New("reply lost")
				}
				return result, nil
			}
			c := open()
			c.cfg.HelperSocket = "/unused-test-helper"
			c.SetRuntimeSnapshot(helper)
			c.SetRuntimeSnapshotLookup(func(context.Context, string, hostruntime.SnapshotCommand) (hostruntime.SnapshotResult, bool, error) {
				return hostruntime.SnapshotResult{}, false, nil
			})
			if c.ReconcileSnapshots(context.Background()) == nil {
				t.Fatal("lost reply accepted")
			}
			c.Close()
			c = open()
			c.cfg.HelperSocket = "/unused-test-helper"
			defer c.Close()
			c.SetRuntimeSnapshot(helper)
			c.SetRuntimeSnapshotLookup(func(context.Context, string, hostruntime.SnapshotCommand) (hostruntime.SnapshotResult, bool, error) {
				return hostruntime.SnapshotResult{}, false, nil
			})
			if err = c.ReconcileSnapshots(context.Background()); err != nil {
				t.Fatal(err)
			}
			want := int32(1)
			if lostHelper {
				want = 2
			}
			if helpers.Load() != want || grants.Load() != want {
				t.Fatal("unexpected replay", helpers.Load(), grants.Load(), want)
			}
			raw, err := readFileState(filepath.Join(dir, "snapshots", command.OperationID+".json"))
			var saved snapshotState
			if err != nil || json.Unmarshal(raw, &saved) != nil || !validSnapshotState(saved) || saved.Completion == nil {
				t.Fatal("completion not retained", err)
			}
			saved.Completion.ManifestSHA256 = strings.Repeat("f", 64)
			if validSnapshotState(saved) {
				t.Fatal("foreign manifest completion accepted")
			}
		})
	}
}
