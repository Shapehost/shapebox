package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/transitiontest"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestTransitionCleanupDeliveryRecovery(t *testing.T) {
	for _, mode := range []string{"large_graph", "fresh", "wrong_scope", "wrong_selection", "lost_helper", "lost_completion", "historical_lookup"} {
		t.Run(mode, func(t *testing.T) {
			q := transitiontest.Cleanup()
			if mode == "large_graph" {
				q = transitiontest.LargeCleanup()
				raw, _ := json.Marshal(q)
				if len(raw) <= 65536 {
					t.Fatal("fixture does not exercise large payload")
				}
			}
			s := checkpointState{Version: 1, Phase: "transition-cleanup", CheckpointID: q.Checkpoints[0].CheckpointID, SHA256: q.SHA256(), TransitionCleanup: &transitionCleanupState{Command: &q}}
			if !s.valid() {
				t.Fatal("invalid fixture")
			}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			executes, completions := 0, 0
			var durable *hostruntime.TransitionCleanupResult
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/transition-cleanup-authorize":
					x := hostruntime.TransitionCleanupExecution{Version: 1, Command: q, DeliveryID: strings.Repeat("b", 32), IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}
					scope := executiongrant.CheckpointTransitionCleanupScope
					if mode == "wrong_scope" {
						scope = executiongrant.CheckpointTransitionTerminalScope
					}
					g, e := signer.SignCheckpoint(scope, x.SHA256(), q.NodeID, q.NodeGenerationSHA256, q.OperationID, now, x.ExpiresAt)
					if e != nil {
						t.Error(e)
					}
					json.NewEncoder(w).Encode(map[string]any{"execution": x, "grant": g})
				case "/v1/nodes/checkpoints/transition-cleanup-complete":
					completions++
					if mode == "lost_completion" && completions == 1 {
						http.Error(w, "lost reply", 500)
						return
					}
					var got hostruntime.TransitionCleanupResult
					if json.NewDecoder(r.Body).Decode(&got) != nil || durable == nil || !sameCheckpointJSON(got, *durable) {
						t.Error("receipt changed")
					}
					json.NewEncoder(w).Encode(map[string]any{"operation_id": q.OperationID, "command_sha256": q.SHA256(), "result": got, "replayed": true})
				default:
					t.Error("unexpected endpoint", r.URL.Path)
					http.Error(w, "unexpected", 500)
				}
			}))
			client := open()
			client.cfg.HelperSocket = "/fixture"
			lookup := func(context.Context, string, hostruntime.TransitionCleanupCommand) (hostruntime.TransitionCleanupResult, bool, error) {
				if durable != nil {
					return *durable, true, nil
				}
				return hostruntime.TransitionCleanupResult{}, false, nil
			}
			runtime := CheckpointRuntime{TransitionCleanupLookup: lookup, TransitionCleanupExecute: func(_ context.Context, _ string, x hostruntime.TransitionCleanupExecution, _ executiongrant.Grant) (hostruntime.TransitionCleanupResult, error) {
				executes++
				records, e := client.readCheckpointInventoryMode(false, false)
				if e != nil {
					t.Error(e)
				}
				if !records[s.key()].Intent {
					t.Error("missing durable execution intent")
				}
				result := transitiontest.CleanupResult(q, time.Now().UTC())
				durable = &result
				if mode == "lost_helper" {
					return hostruntime.TransitionCleanupResult{}, errors.New("lost helper reply")
				}
				return result, nil
			}}
			client.SetCheckpointRuntime(runtime)
			if mode == "historical_lookup" {
				result := transitiontest.CleanupResult(q, time.Now().UTC().Add(-time.Minute))
				durable = &result
				if e := client.saveCheckpoint(s); e != nil {
					t.Fatal(e)
				}
			}
			hash := s.SHA256
			if mode == "wrong_selection" {
				hash = strings.Repeat("f", 64)
			}
			e := client.DeliverTransitionRecovery(context.Background(), s.Phase, q.OperationID, hash)
			if strings.HasPrefix(mode, "wrong_") {
				defer client.Close()
				if e == nil || executes != 0 || completions != 0 {
					t.Fatal("invalid selection crossed mutation", e, executes, completions)
				}
				return
			}
			if mode == "lost_helper" && (e != nil || completions != 1) {
				// CKP-100: one lookup in the same delivery adopts the durable
				// receipt, so a lost helper reply completes without redelivery.
				t.Fatal("durable receipt not adopted after lost helper reply", e, completions)
			}
			if mode == "lost_completion" {
				if e == nil {
					t.Fatal("failure hidden")
				}
				client.Close()
				client = open()
				client.cfg.HelperSocket = "/fixture"
				client.SetCheckpointRuntime(CheckpointRuntime{TransitionCleanupLookup: lookup})
				e = client.DeliverTransitionRecovery(context.Background(), s.Phase, q.OperationID, s.SHA256)
			}
			defer client.Close()
			if e != nil {
				t.Fatal(e)
			}
			wantExec, wantComplete := 1, 1
			if mode == "historical_lookup" {
				wantExec = 0
			}
			if mode == "lost_completion" {
				wantComplete = 2
			}
			if executes != wantExec || completions != wantComplete {
				t.Fatal("mutation repeated", executes, completions)
			}
			records, e := client.readCheckpointInventoryMode(false, false)
			if e != nil {
				t.Fatal(e)
			}
			stored := records[s.key()]
			if !stored.Completed || stored.TransitionCleanup.Command != nil || stored.TransitionCleanup.Result == nil {
				t.Fatal("receipt not compacted durably")
			}
		})
	}
}
