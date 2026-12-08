package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestOrdinaryCleanupExplicitRepairPreservesPriorIntents(t *testing.T) {
	for _, mode := range []string{"partial", "undelivered", "lost_repair_reply", "prior_result_wins", "wrong_repair_operation", "skip_repair2", "foreign_repair_reply"} {
		t.Run(mode, func(t *testing.T) {
			q := ordinaryCleanupNodeFixture(t)
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			var initial hostruntime.OrdinaryResumeCleanupExecution
			var durable *hostruntime.OrdinaryResumeCleanupResult
			var protected *hostruntime.OrdinaryResumeCleanupExecution
			var issuedHash string
			repair := hostruntime.OrdinaryResumeCleanupRepair{Generation: 2, OperationID: strings.Repeat("8", 32)}
			if mode == "skip_repair2" {
				repair.Generation = 1
			}
			prepares, executes, acks := 0, 0, 0
			var client *Client
			sign := func(scope, hash, operation string, now, until time.Time) executiongrant.Grant {
				g, e := signer.SignCheckpoint(scope, hash, q.Disposal.Command.Recovery.Command.Resume.Manifest.Source.NodeID, q.Disposal.Command.Recovery.Command.Resume.Identity.NodeGenerationSHA256, operation, now, until)
				if e != nil {
					t.Fatal(e)
				}
				return g
			}
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-next":
					json.NewEncoder(w).Encode(map[string]any{"cleanup": map[string]any{"checkpoint_id": q.Disposal.Command.Recovery.Command.Resume.Manifest.CheckpointID, "command": q, "last_issued_execution_sha256": func() string {
						if issuedHash != "" {
							return issuedHash
						}
						return initial.SHA256()
					}()}})
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-next":
					repair.PriorExecutionSHA256 = initial.SHA256()
					if protected != nil {
						repair.PriorExecutionSHA256 = protected.SHA256()
					}
					var selection map[string]string
					json.NewDecoder(r.Body).Decode(&selection)
					if mode == "skip_repair2" && selection["operation_id"] == strings.Repeat("9", 32) {
						late := repair
						late.Generation = 2
						late.OperationID = selection["operation_id"]
						json.NewEncoder(w).Encode(map[string]any{"repair": map[string]any{"command": q, "repair": late}})
						return
					}
					if mode == "prior_result_wins" {
						result := ordinaryCleanupNodeResult(initial)
						durable = &result
					}
					json.NewEncoder(w).Encode(map[string]any{"repair": map[string]any{"command": q, "repair": repair}})
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-prepare-authorize":
					request := hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
					op := q.OperationID
					if strings.Contains(r.URL.Path, "repair-") {
						request.Repair = repair
						op = repair.OperationID
					}
					if mode == "wrong_repair_operation" {
						op = q.OperationID
					}
					json.NewEncoder(w).Encode(map[string]any{"request": request, "grant": sign(executiongrant.OrdinaryResumeCleanupPrepareScope, request.SHA256(), op, now, request.ExpiresAt)})
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-authorize", "/v1/nodes/checkpoints/ordinary-resume-cleanup-repair-authorize":
					var e hostruntime.OrdinaryResumeCleanupExecution
					json.NewDecoder(r.Body).Decode(&e)
					op := q.OperationID
					if !e.Preparation.Repair.IsZero() {
						op = e.Preparation.Repair.OperationID
					}
					json.NewEncoder(w).Encode(map[string]any{"grant": sign(executiongrant.OrdinaryResumeCleanupScope, e.SHA256(), op, now, now.Add(20*time.Second))})
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-complete":
					acks++
					var result hostruntime.OrdinaryResumeCleanupResult
					json.NewDecoder(r.Body).Decode(&result)
					if durable == nil || result.SHA256() != durable.SHA256() {
						t.Error("unproven terminal result")
					}
					json.NewEncoder(w).Encode(map[string]any{"cleanup": result, "replayed": true})
				default:
					t.Error("unrelated repair traffic", r.URL.Path)
					http.Error(w, "invalid", 400)
				}
			}))
			client = open()
			client.cfg.HelperSocket = "/fixture"
			runtime := CheckpointRuntime{
				OrdinaryResumeCleanupLookup: func(context.Context, string, hostruntime.OrdinaryResumeCleanupCommand) (hostruntime.OrdinaryResumeCleanupResult, bool, error) {
					if durable != nil {
						return *durable, true, nil
					}
					return hostruntime.OrdinaryResumeCleanupResult{}, false, nil
				},
				OrdinaryResumeCleanupInspect: func(context.Context, string, hostruntime.OrdinaryResumeCleanupCommand) (hostruntime.OrdinaryResumeCleanupProgress, error) {
					p := hostruntime.OrdinaryResumeCleanupProgress{Version: 1, CommandSHA256: q.SHA256()}
					if mode != "undelivered" {
						p.ExecutionPresent = true
						p.LastExecutionSHA256 = initial.SHA256()
						if protected != nil {
							p.LastExecutionSHA256 = protected.SHA256()
							p.RepairGeneration = protected.Preparation.Repair.Generation
						}
					}
					return p, nil
				},
				OrdinaryResumeCleanupPrepare: func(_ context.Context, _ string, request hostruntime.OrdinaryResumeCleanupPreparationRequest, _ executiongrant.Grant) (hostruntime.OrdinaryResumeCleanupPreparation, error) {
					prepares++
					return ordinaryCleanupNodePreparation(request), nil
				},
				OrdinaryResumeCleanupExecute: func(_ context.Context, _ string, e hostruntime.OrdinaryResumeCleanupExecution, _ executiongrant.Grant) (hostruntime.OrdinaryResumeCleanupResult, error) {
					executes++
					if executes == 1 {
						initial = e
						return hostruntime.OrdinaryResumeCleanupResult{}, errors.New("uncertain first delivery")
					}
					records, err := client.readCheckpoints()
					if err != nil {
						t.Fatal(err)
					}
					state := records["ordinary-resume-cleanup-"+q.SHA256()].OrdinaryResumeCleanup
					wantHistory := 1
					if mode == "skip_repair2" && executes == 3 {
						wantHistory = 2
					}
					if len(state.PriorPreparations) != wantHistory || (hostruntime.OrdinaryResumeCleanupExecution{Command: state.Command, Preparation: state.PriorPreparations[0]}).SHA256() != initial.SHA256() || state.SelectedRepair != repair || !state.ExecutionIntent {
						t.Fatal("repair overwrote original intent or lost binding")
					}
					if mode == "skip_repair2" && executes == 2 {
						copy := e
						protected = &copy
						return hostruntime.OrdinaryResumeCleanupResult{}, errors.New("partial repair one")
					}
					result := ordinaryCleanupNodeResult(e)
					durable = &result
					if mode == "foreign_repair_reply" {
						// The lookup after the lost reply returns a receipt for
						// neither the repair nor its recorded prior execution.
						other := e.Preparation
						other.SessionID = strings.Repeat("9", 32)
						foreign := ordinaryCleanupNodeResult(hostruntime.OrdinaryResumeCleanupExecution{Command: q, Preparation: other})
						durable = &foreign
						return hostruntime.OrdinaryResumeCleanupResult{}, errors.New("lost repair reply")
					}
					if mode == "lost_repair_reply" {
						return hostruntime.OrdinaryResumeCleanupResult{}, errors.New("lost repair reply")
					}
					return result, nil
				},
			}
			client.SetCheckpointRuntime(runtime)
			if err := client.DeliverOrdinaryResumeCleanup(context.Background(), q.OperationID, q.SHA256()); err == nil {
				t.Fatal("uncertain first attempt succeeded")
			}
			if err := client.DeliverOrdinaryResumeCleanup(context.Background(), q.OperationID, q.SHA256()); err == nil || executes != 1 {
				t.Fatal("automatic uncertain redelivery", err, executes)
			}
			progress, err := client.InspectOrdinaryResumeCleanup(context.Background(), q.OperationID, q.SHA256())
			if err != nil || progress.SuggestedPriorExecutionSHA256 != initial.SHA256() {
				t.Fatal("non-guessing prior inspection", err)
			}
			if mode == "undelivered" && progress.Helper.ExecutionPresent {
				t.Fatal("fabricated helper execution")
			}
			cfg := client.cfg
			client.Close()
			client, err = OpenHistoricalRecovery(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			client.SetCheckpointRuntime(runtime)
			err = client.DeliverOrdinaryResumeCleanupRepair(context.Background(), q.OperationID, q.SHA256(), repair.OperationID)

			if mode == "skip_repair2" {
				if err == nil || protected == nil {
					t.Fatal("partial generation one not retained", err)
				}
				skipped := *protected
				skipped.Preparation.Repair = hostruntime.OrdinaryResumeCleanupRepair{Generation: 2, OperationID: strings.Repeat("9", 32), PriorExecutionSHA256: protected.SHA256()}
				issuedHash = skipped.SHA256()
				repair = hostruntime.OrdinaryResumeCleanupRepair{Generation: 3, OperationID: strings.Repeat("ab", 16), PriorExecutionSHA256: protected.SHA256()}
				inspection, e := client.InspectOrdinaryResumeCleanup(context.Background(), q.OperationID, q.SHA256())
				if e != nil || inspection.SuggestedPriorExecutionSHA256 != protected.SHA256() || inspection.LastIssuedExecutionSHA256 != issuedHash {
					t.Fatal("protected generation lost to undelivered issue", e)
				}
				err = client.DeliverOrdinaryResumeCleanupRepair(context.Background(), q.OperationID, q.SHA256(), repair.OperationID)
			}
			if mode == "wrong_repair_operation" {
				if err == nil || executes != 1 {
					t.Fatal("wrong repair grant executed", err)
				}
				return
			}
			if mode == "foreign_repair_reply" {
				// CKP-18: the same-delivery lookup adopts only the repair's own
				// receipt or its recorded prior execution, never another one.
				records, e := client.readCheckpoints()
				if e != nil {
					t.Fatal(e)
				}
				state := records["ordinary-resume-cleanup-"+q.SHA256()].OrdinaryResumeCleanup
				if err == nil || acks != 0 || executes != 2 || state == nil || !state.ExecutionIntent || state.Result != nil {
					t.Fatal("foreign receipt adopted after lost repair reply", err, acks, executes)
				}
				return
			}
			if mode == "lost_repair_reply" {
				// CKP-18: the lost reply's durable repair receipt is adopted by
				// lookup in the same delivery; a replay returns it unchanged.
				if err != nil {
					t.Fatal("lost repair reply not reconciled by lookup", err)
				}
				err = client.DeliverOrdinaryResumeCleanupRepair(context.Background(), q.OperationID, q.SHA256(), repair.OperationID)
			}
			if err != nil {
				t.Fatal("explicit repair", err)
			}
			expected := 2
			if mode == "skip_repair2" {
				expected = 3
			}
			if mode == "prior_result_wins" {
				expected = 1
			}
			if executes != expected || prepares != expected || acks != 1 {
				t.Fatal("repair replayed or lost terminal precedence", executes, prepares, acks)
			}
			records, err := client.readCheckpoints()
			if err != nil {
				t.Fatal(err)
			}
			state := records["ordinary-resume-cleanup-"+q.SHA256()]
			wantHistory := 1
			if mode == "skip_repair2" {
				wantHistory = 2
			}
			if !state.Completed || len(state.OrdinaryResumeCleanup.PriorPreparations) != wantHistory {
				t.Fatal("repair evidence not retained")
			}
			if mode == "skip_repair2" {
				if e := client.DeliverOrdinaryResumeCleanupRepair(context.Background(), q.OperationID, q.SHA256(), strings.Repeat("9", 32)); e == nil || executes != 3 {
					t.Fatal("late generation two crossed journal fence", e)
				}
			}

		})
	}
}
