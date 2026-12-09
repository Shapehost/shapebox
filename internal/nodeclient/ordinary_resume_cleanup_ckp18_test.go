package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// CKP-18: the helper's durable receipt decides an ordinary cleanup's outcome.
// A refused, late or lost execute response neither fails a committed cleanup
// nor authorizes a second execution, and a replay returns the recorded result.
func TestOrdinaryCleanupLostResponseOrderings(t *testing.T) {
	for _, mode := range []string{"lost_before_receipt", "lost_after_receipt", "deadline_between_receipt_and_response", "replay_after_deadline", "foreign_receipt"} {
		t.Run(mode, func(t *testing.T) {
			q := ordinaryCleanupNodeFixture(t)
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			sign := func(scope, hash string, now, until time.Time) executiongrant.Grant {
				g, e := signer.SignCheckpoint(scope, hash, q.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID, q.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, q.OperationID, now, until)
				if e != nil {
					t.Fatal(e)
				}
				return g
			}
			var durable *hostruntime.OrdinaryResumeCleanupResult
			var grant executiongrant.Grant
			var acked []hostruntime.OrdinaryResumeCleanupResult
			prepares, authorizes, executes, lookups := 0, 0, 0, 0
			lookupDown := false
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-next":
					json.NewEncoder(w).Encode(map[string]any{"cleanup": map[string]any{"checkpoint_id": q.Disposal.Command.Recovery.Command.Resume.Manifest.CheckpointID, "command": q}})
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-prepare-authorize":
					prepares++
					request := hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
					json.NewEncoder(w).Encode(map[string]any{"request": request, "grant": sign(executiongrant.OrdinaryResumeCleanupPrepareScope, request.SHA256(), now, request.ExpiresAt)})
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-authorize":
					authorizes++
					var e hostruntime.OrdinaryResumeCleanupExecution
					json.NewDecoder(r.Body).Decode(&e)
					grant = sign(executiongrant.OrdinaryResumeCleanupScope, e.SHA256(), now, now.Add(300*time.Millisecond))
					json.NewEncoder(w).Encode(map[string]any{"grant": grant})
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-complete":
					var result hostruntime.OrdinaryResumeCleanupResult
					json.NewDecoder(r.Body).Decode(&result)
					acked = append(acked, result)
					json.NewEncoder(w).Encode(map[string]any{"cleanup": result, "replayed": len(acked) > 1})
				default:
					t.Error("unrelated traffic", r.URL.Path)
					http.Error(w, "forbidden", 403)
				}
			}))
			client := open()
			client.cfg.HelperSocket = "/fixture"
			runtime := CheckpointRuntime{
				OrdinaryResumeCleanupLookup: func(context.Context, string, hostruntime.OrdinaryResumeCleanupCommand) (hostruntime.OrdinaryResumeCleanupResult, bool, error) {
					lookups++
					if lookupDown {
						return hostruntime.OrdinaryResumeCleanupResult{}, false, errors.New("helper restarting")
					}
					if durable != nil {
						return *durable, true, nil
					}
					return hostruntime.OrdinaryResumeCleanupResult{}, false, nil
				},
				OrdinaryResumeCleanupPrepare: func(_ context.Context, _ string, request hostruntime.OrdinaryResumeCleanupPreparationRequest, _ executiongrant.Grant) (hostruntime.OrdinaryResumeCleanupPreparation, error) {
					return ordinaryCleanupNodePreparation(request), nil
				},
				OrdinaryResumeCleanupExecute: func(_ context.Context, _ string, e hostruntime.OrdinaryResumeCleanupExecution, _ executiongrant.Grant) (hostruntime.OrdinaryResumeCleanupResult, error) {
					executes++
					result := ordinaryCleanupNodeResult(e)
					switch mode {
					case "lost_before_receipt":
						return hostruntime.OrdinaryResumeCleanupResult{}, errors.New("transport lost before receipt")
					case "foreign_receipt":
						// A receipt for another preparation of the same command.
						other := e.Preparation
						other.SessionID = strings.Repeat("9", 32)
						foreign := ordinaryCleanupNodeResult(hostruntime.OrdinaryResumeCleanupExecution{Command: q, Preparation: other})
						durable = &foreign
						return hostruntime.OrdinaryResumeCleanupResult{}, errors.New("transport lost")
					case "deadline_between_receipt_and_response":
						// Stamped and published inside the grant; the helper's
						// response is built only after the grant expired.
						result.CompletedAt = grant.Payload.ExpiresAt.Add(-time.Nanosecond)
						durable = &result
						time.Sleep(time.Until(grant.Payload.ExpiresAt.Add(50 * time.Millisecond)))
						return hostruntime.OrdinaryResumeCleanupResult{}, errors.New("409 ordinary cleanup unavailable")
					case "replay_after_deadline":
						durable = &result
						lookupDown = true
						return hostruntime.OrdinaryResumeCleanupResult{}, errors.New("transport lost")
					}
					durable = &result
					return hostruntime.OrdinaryResumeCleanupResult{}, errors.New("transport lost after receipt")
				},
			}
			client.SetCheckpointRuntime(runtime)
			saved := func() *ordinaryResumeCleanupState {
				records, e := client.readCheckpoints()
				if e != nil {
					t.Fatal(e)
				}
				return records["ordinary-resume-cleanup-"+q.SHA256()].OrdinaryResumeCleanup
			}
			err := client.DeliverOrdinaryResumeCleanup(context.Background(), q.OperationID, q.SHA256())
			// Exactly one lookup follows the refused or lost response (the
			// other is the start-of-flush lookup), whatever it returns.
			if lookups != 2 {
				t.Fatal("lookups after lost response", lookups)
			}
			switch mode {
			case "lost_after_receipt", "deadline_between_receipt_and_response":
				if err != nil || len(acked) != 1 || durable == nil || !sameCheckpointJSON(acked[0], durable) || executes != 1 || lookups != 2 {
					t.Fatal("durable receipt not adopted after lost response", err, len(acked), executes, lookups)
				}
				if s := saved(); s == nil || s.Result == nil || s.Result.SHA256() != durable.SHA256() {
					t.Fatal("adopted receipt not journaled")
				}
				if mode == "deadline_between_receipt_and_response" && !time.Now().After(grant.Payload.ExpiresAt) {
					t.Fatal("fixture did not deliver after grant expiry")
				}
			case "lost_before_receipt", "replay_after_deadline", "foreign_receipt":
				if err == nil || len(acked) != 0 || executes != 1 {
					t.Fatal("uncertain cleanup reported", err, len(acked), executes)
				}
				if s := saved(); s == nil || !s.ExecutionIntent || s.Result != nil {
					t.Fatal("uncertain execution intent not preserved")
				}
			}
			// Replay after the execution grant expired, from a restarted node.
			time.Sleep(time.Until(grant.Payload.ExpiresAt.Add(50 * time.Millisecond)))
			lookupDown = false
			cfg := client.cfg
			client.Close()
			client, err = OpenHistoricalRecovery(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			client.SetCheckpointRuntime(runtime)
			before := len(acked)
			err = client.DeliverOrdinaryResumeCleanup(context.Background(), q.OperationID, q.SHA256())
			switch mode {
			case "lost_after_receipt", "deadline_between_receipt_and_response":
				if err != nil || len(acked) != before {
					t.Fatal("completed cleanup redelivered", err, len(acked))
				}
			case "replay_after_deadline":
				if err != nil || len(acked) != 1 || !sameCheckpointJSON(acked[0], durable) {
					t.Fatal("replay did not return recorded receipt", err, len(acked))
				}
			case "lost_before_receipt", "foreign_receipt":
				if err == nil || len(acked) != 0 {
					t.Fatal("uncertain cleanup completed without its receipt", err, len(acked))
				}
			}
			// No ordering may authorize or run a second execution.
			if executes != 1 || authorizes != 1 || prepares != 1 {
				t.Fatal("cleanup re-executed", executes, authorizes, prepares)
			}
			if mode == "lost_after_receipt" || mode == "deadline_between_receipt_and_response" || mode == "replay_after_deadline" {
				// A late, different helper answer cannot flip the recorded result.
				first := *durable
				late := first
				late.CompletedAt = first.CompletedAt.Add(-time.Microsecond)
				durable = &late
				if err = client.DeliverOrdinaryResumeCleanup(context.Background(), q.OperationID, q.SHA256()); err != nil {
					t.Fatal(err)
				}
				if s := saved(); s == nil || s.Result == nil || s.Result.SHA256() != first.SHA256() || len(acked) != 1 {
					t.Fatal("late helper answer replaced durable result")
				}
			}
		})
	}
}
