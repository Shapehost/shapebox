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

func TestOrdinaryDisposalExplicitRepairPreservesPriorIntents(t *testing.T) {
	for _, mode := range []string{"partial", "undelivered", "lost_repair_reply", "prior_result_wins", "wrong_repair_operation", "skip_repair2"} {
		t.Run(mode, func(t *testing.T) {
			q := ordinaryDisposalNodeFixture(t)
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			var initial hostruntime.OrdinaryResumeDisposalExecution
			var durable *hostruntime.OrdinaryResumeDisposalResult
			var protected *hostruntime.OrdinaryResumeDisposalExecution
			var issuedHash string
			repair := hostruntime.OrdinaryResumeDisposalRepair{Generation: 2, OperationID: strings.Repeat("8", 32)}
			if mode == "skip_repair2" {
				repair.Generation = 1
			}
			prepares, executes, acks := 0, 0, 0
			var client *Client
			sign := func(scope, hash, operation string, now, until time.Time) executiongrant.Grant {
				g, e := signer.SignCheckpoint(scope, hash, q.Recovery.Command.Resume.Manifest.Source.NodeID, q.Recovery.Command.Resume.Identity.NodeGenerationSHA256, operation, now, until)
				if e != nil {
					t.Fatal(e)
				}
				return g
			}
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/ordinary-resume-disposal-next":
					json.NewEncoder(w).Encode(map[string]any{"disposal": map[string]any{"checkpoint_id": q.Recovery.Command.Resume.Manifest.CheckpointID, "command": q, "last_issued_execution_sha256": func() string {
						if issuedHash != "" {
							return issuedHash
						}
						return initial.SHA256()
					}()}})
				case "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-next":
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
						result := ordinaryDisposalNodeResult(initial)
						durable = &result
					}
					json.NewEncoder(w).Encode(map[string]any{"repair": map[string]any{"command": q, "repair": repair}})
				case "/v1/nodes/checkpoints/ordinary-resume-disposal-prepare-authorize", "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-prepare-authorize":
					request := hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
					op := q.OperationID
					if strings.Contains(r.URL.Path, "repair-") {
						request.Repair = repair
						op = repair.OperationID
					}
					if mode == "wrong_repair_operation" {
						op = q.OperationID
					}
					json.NewEncoder(w).Encode(map[string]any{"request": request, "grant": sign(executiongrant.OrdinaryResumeDisposalPrepareScope, request.SHA256(), op, now, request.ExpiresAt)})
				case "/v1/nodes/checkpoints/ordinary-resume-disposal-authorize", "/v1/nodes/checkpoints/ordinary-resume-disposal-repair-authorize":
					var e hostruntime.OrdinaryResumeDisposalExecution
					json.NewDecoder(r.Body).Decode(&e)
					op := q.OperationID
					if !e.Preparation.Repair.IsZero() {
						op = e.Preparation.Repair.OperationID
					}
					json.NewEncoder(w).Encode(map[string]any{"grant": sign(executiongrant.OrdinaryResumeDisposalScope, e.SHA256(), op, now, now.Add(20*time.Second))})
				case "/v1/nodes/checkpoints/ordinary-resume-disposal-complete":
					acks++
					var result hostruntime.OrdinaryResumeDisposalResult
					json.NewDecoder(r.Body).Decode(&result)
					if durable == nil || result.SHA256() != durable.SHA256() {
						t.Error("unproven terminal result")
					}
					json.NewEncoder(w).Encode(map[string]any{"disposal": result, "replayed": true})
				default:
					t.Error("unrelated repair traffic", r.URL.Path)
					http.Error(w, "invalid", 400)
				}
			}))
			client = open()
			client.cfg.HelperSocket = "/fixture"
			runtime := CheckpointRuntime{
				OrdinaryResumeDisposalLookup: func(context.Context, string, hostruntime.OrdinaryResumeDisposalCommand) (hostruntime.OrdinaryResumeDisposalResult, bool, error) {
					if durable != nil {
						return *durable, true, nil
					}
					return hostruntime.OrdinaryResumeDisposalResult{}, false, nil
				},
				OrdinaryResumeDisposalInspect: func(context.Context, string, hostruntime.OrdinaryResumeDisposalCommand) (hostruntime.OrdinaryResumeDisposalProgress, error) {
					p := hostruntime.OrdinaryResumeDisposalProgress{Version: 1, CommandSHA256: q.SHA256()}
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
				OrdinaryResumeDisposalPrepare: func(_ context.Context, _ string, request hostruntime.OrdinaryResumeDisposalPreparationRequest, _ executiongrant.Grant) (hostruntime.OrdinaryResumeDisposalPreparation, error) {
					prepares++
					return ordinaryDisposalNodePreparation(request), nil
				},
				OrdinaryResumeDisposalExecute: func(_ context.Context, _ string, e hostruntime.OrdinaryResumeDisposalExecution, _ executiongrant.Grant) (hostruntime.OrdinaryResumeDisposalResult, error) {
					executes++
					if executes == 1 {
						initial = e
						return hostruntime.OrdinaryResumeDisposalResult{}, errors.New("uncertain first delivery")
					}
					records, err := client.readCheckpoints()
					if err != nil {
						t.Fatal(err)
					}
					state := records["ordinary-resume-disposal-"+q.SHA256()].OrdinaryResumeDisposal
					wantHistory := 1
					if mode == "skip_repair2" && executes == 3 {
						wantHistory = 2
					}
					if len(state.PriorExecutions) != wantHistory || state.PriorExecutions[0].SHA256() != initial.SHA256() || state.SelectedRepair != repair || !state.ExecutionIntent {
						t.Fatal("repair overwrote original intent or lost binding")
					}
					if mode == "skip_repair2" && executes == 2 {
						copy := e
						protected = &copy
						return hostruntime.OrdinaryResumeDisposalResult{}, errors.New("partial repair one")
					}
					result := ordinaryDisposalNodeResult(e)
					durable = &result
					if mode == "lost_repair_reply" {
						return hostruntime.OrdinaryResumeDisposalResult{}, errors.New("lost repair reply")
					}
					return result, nil
				},
			}
			client.SetCheckpointRuntime(runtime)
			if err := client.DeliverOrdinaryResumeDisposal(context.Background(), q.OperationID, q.SHA256()); err == nil {
				t.Fatal("uncertain first attempt succeeded")
			}
			if err := client.DeliverOrdinaryResumeDisposal(context.Background(), q.OperationID, q.SHA256()); err == nil || executes != 1 {
				t.Fatal("automatic uncertain redelivery", err, executes)
			}
			progress, err := client.InspectOrdinaryResumeDisposal(context.Background(), q.OperationID, q.SHA256())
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
			err = client.DeliverOrdinaryResumeDisposalRepair(context.Background(), q.OperationID, q.SHA256(), repair.OperationID)

			if mode == "skip_repair2" {
				if err == nil || protected == nil {
					t.Fatal("partial generation one not retained", err)
				}
				skipped := *protected
				skipped.Preparation.Repair = hostruntime.OrdinaryResumeDisposalRepair{Generation: 2, OperationID: strings.Repeat("9", 32), PriorExecutionSHA256: protected.SHA256()}
				issuedHash = skipped.SHA256()
				repair = hostruntime.OrdinaryResumeDisposalRepair{Generation: 3, OperationID: strings.Repeat("ab", 16), PriorExecutionSHA256: protected.SHA256()}
				inspection, e := client.InspectOrdinaryResumeDisposal(context.Background(), q.OperationID, q.SHA256())
				if e != nil || inspection.SuggestedPriorExecutionSHA256 != protected.SHA256() || inspection.LastIssuedExecutionSHA256 != issuedHash {
					t.Fatal("protected generation lost to undelivered issue", e)
				}
				err = client.DeliverOrdinaryResumeDisposalRepair(context.Background(), q.OperationID, q.SHA256(), repair.OperationID)
			}
			if mode == "wrong_repair_operation" {
				if err == nil || executes != 1 {
					t.Fatal("wrong repair grant executed", err)
				}
				return
			}
			if mode == "lost_repair_reply" {
				// CKP-100: the lost reply's durable repair receipt is adopted by
				// lookup in the same delivery; a replay returns it unchanged.
				if err != nil {
					t.Fatal("lost repair reply not reconciled by lookup", err)
				}
				err = client.DeliverOrdinaryResumeDisposalRepair(context.Background(), q.OperationID, q.SHA256(), repair.OperationID)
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
			state := records["ordinary-resume-disposal-"+q.SHA256()]
			wantHistory := 1
			if mode == "skip_repair2" {
				wantHistory = 2
			}
			if !state.Completed || len(state.OrdinaryResumeDisposal.PriorExecutions) != wantHistory {
				t.Fatal("repair evidence not retained")
			}
			if mode == "skip_repair2" {
				if e := client.DeliverOrdinaryResumeDisposalRepair(context.Background(), q.OperationID, q.SHA256(), strings.Repeat("9", 32)); e == nil || executes != 3 {
					t.Fatal("late generation two crossed journal fence", e)
				}
			}

		})
	}
}
