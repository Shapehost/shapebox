package nodeclient

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCanceledDiscoveryReopenPrunesOnlyExactReadOnlyPhase(t *testing.T) {
	for _, bad := range []bool{false, true} {
		t.Run(map[bool]string{false: "refreshed-then-canceled", true: "foreign-source"}[bad], func(t *testing.T) {
			sc, _ := nodeCheckpointFixture()
			now := time.Now().UTC()
			old := hostruntime.CheckpointDiscovery{Version: 1, CheckpointID: strings.Repeat("1", 32), ChallengeID: strings.Repeat("2", 32), Source: sc.Source, Resources: sc.Resources, IssuedAt: now.Add(-2 * time.Minute), ExpiresAt: now.Add(-time.Minute)}
			next := old
			next.CheckpointID = sc.CheckpointID
			next.ChallengeID = strings.Repeat("3", 32)
			next.IssuedAt = now
			next.ExpiresAt = now.Add(time.Minute)
			delivered := 0
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/next":
					json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: next.CheckpointID, NodeID: sc.Source.NodeID, State: "discovering", Discovery: next}})
				case "/v1/nodes/checkpoints/discovery-cancellation":
					proof := machines.CheckpointDiscoveryCancellation{CheckpointID: old.CheckpointID, NodeID: sc.Source.NodeID, DiscoverySHA256: old.SHA256(), SourceOperationID: old.Source.StartOperationID, Canceled: true}
					if bad {
						proof.SourceOperationID = strings.Repeat("f", 32)
					}
					json.NewEncoder(w).Encode(proof)
				case "/v1/nodes/checkpoints/discovery-authorize":
					json.NewEncoder(w).Encode(map[string]any{"grant": executiongrant.Grant{Payload: executiongrant.Payload{Scope: executiongrant.CheckpointDiscoveryScope, NodeID: sc.Source.NodeID, NodeGenerationSHA256: sc.Source.NodeGenerationSHA256, OperationID: sc.Source.SuspendOperationID, CommandSHA256: next.SHA256(), IssuedAt: now, ExpiresAt: now.Add(25 * time.Second)}}})
				case "/v1/nodes/checkpoints/discovery-complete":
					delivered++
					json.NewEncoder(w).Encode(map[string]any{"checkpoint": machines.CheckpointOperation{ID: next.CheckpointID, NodeID: sc.Source.NodeID, Discovery: next, SuspendCommand: &sc}, "replayed": false})
				default:
					t.Error("unexpected route", r.URL.Path)
					http.Error(w, "unexpected", 403)
				}
			}))
			c := open()
			state := checkpointState{Version: 1, Phase: "discovery", CheckpointID: old.CheckpointID, SHA256: old.SHA256(), Discovery: &old, Intent: true}
			if e := c.saveCheckpoint(state); e != nil {
				t.Fatal(e)
			}
			mutation := checkpointState{Version: 1, Phase: "suspend", CheckpointID: sc.CheckpointID, SHA256: sc.SHA256(), Suspend: &sc, Intent: true}
			if e := c.saveCheckpoint(mutation); e != nil {
				t.Fatal(e)
			}
			c.Close()
			c = open()
			defer c.Close()
			c.cfg.HelperSocket = "/fixture"
			c.SetCheckpointRuntime(CheckpointRuntime{Discover: func(context.Context, string, hostruntime.CheckpointDiscovery, executiongrant.Grant) (hostruntime.CheckpointDiscoveryResult, error) {
				return hostruntime.CheckpointDiscoveryResult{Version: 1, Discovery: next, RequestSHA256: next.SHA256(), Compatibility: sc.Compatibility, ProfileSHA256: sc.Source.ProfileSHA256, GuestBootID: sc.Source.GuestBootID, ObservedAt: now}, nil
			}})
			e := c.ReconcileCheckpoints(context.Background())
			if (e != nil) != bad {
				t.Fatal("reconcile", e)
			}
			records, e := c.readCheckpoints()
			if e != nil {
				t.Fatal(e)
			}
			_, retained := records[state.key()]
			if _, ok := records[mutation.key()]; !ok {
				t.Fatal("mutation journal pruned")
			}
			if retained != bad || (!bad && delivered != 1) || (bad && delivered != 0) {
				t.Fatal("proof compaction or delivery", retained, delivered)
			}
		})
	}
}
