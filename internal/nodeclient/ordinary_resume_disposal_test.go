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

func ordinaryDisposalNodeFixture(t *testing.T) hostruntime.OrdinaryResumeDisposalCommand {
	c := ordinaryRecoveryNodeFixture(t)
	now := time.Now().UTC()
	q := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	p := ordinaryRecoveryNodePreparation(q)
	r := ordinaryRecoveryNodeResult(hostruntime.OrdinaryResumeRecoveryExecution{Command: c, Preparation: p})
	out := hostruntime.OrdinaryResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("7", 32), Recovery: r, HelperSHA256: c.RecoveryHelperSHA256, IssuedAt: r.CompletedAt}
	if !out.Valid() {
		t.Fatal("invalid disposal fixture")
	}
	return out
}
func ordinaryDisposalNodePreparation(q hostruntime.OrdinaryResumeDisposalPreparationRequest) hostruntime.OrdinaryResumeDisposalPreparation {
	now := time.Now().UTC()
	e := q.Command.Recovery.Preparation.Executor
	e.HelperSHA256 = q.Command.HelperSHA256
	e.ObservedAt = now
	return hostruntime.OrdinaryResumeDisposalPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("4", 32), InventorySHA256: strings.Repeat("5", 64), QuarantineSHA256: strings.Repeat("6", 64), Executor: e, RootBytes: q.Command.Recovery.Command.Prepared.RootSize, DataBytes: q.Command.Recovery.Command.Prepared.DataSize, PreparedAt: now, ExpiresAt: q.ExpiresAt, Repair: q.Repair}
}
func ordinaryDisposalNodeResult(e hostruntime.OrdinaryResumeDisposalExecution) hostruntime.OrdinaryResumeDisposalResult {
	return hostruntime.OrdinaryResumeDisposalResult{Version: 1, Command: e.Command, Preparation: e.Preparation, ExecutionSHA256: e.SHA256(), TerminalFenceSHA256: e.Command.Recovery.FenceSHA256, QuarantineSHA256: e.Preparation.QuarantineSHA256, ObjectsRemoved: true, SourcePayloadPreserved: true, CheckpointPayloadPreserved: true, RemovedRootBytes: e.Preparation.RootBytes, RemovedDataBytes: e.Preparation.DataBytes, ReleasedCopyDiskMiB: e.Command.CopyBudgetMiB(), CompletedAt: time.Now().UTC()}
}
func TestOrdinaryDisposalDurableSelectedDelivery(t *testing.T) {
	for _, mode := range []string{"lost_ack", "lost_helper_response", "uncertain", "wrong_prepare_scope", "wrong_execute_binding", "wrong_ack", "wrong_selection", "remote_missing", "remote_mismatch", "prepare_retry", "wrong_helper_receipt"} {
		t.Run(mode, func(t *testing.T) {
			q := ordinaryDisposalNodeFixture(t)
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			sign := func(scope, hash string, now, until time.Time) executiongrant.Grant {
				g, e := signer.SignCheckpoint(scope, hash, q.Recovery.Command.Resume.Manifest.Source.NodeID, q.Recovery.Command.Resume.Identity.NodeGenerationSHA256, q.OperationID, now, until)
				if e != nil {
					t.Fatal(e)
				}
				return g
			}
			var durable *hostruntime.OrdinaryResumeDisposalResult
			var remote *hostruntime.OrdinaryResumeDisposalResult
			if mode == "remote_missing" || mode == "remote_mismatch" {
				now := time.Now().UTC()
				request := hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
				prep := ordinaryDisposalNodePreparation(request)
				result := ordinaryDisposalNodeResult(hostruntime.OrdinaryResumeDisposalExecution{Command: q, Preparation: prep})
				remote = &result
				if mode == "remote_mismatch" {
					different := result
					different.QuarantineSHA256 = strings.Repeat("c", 64)
					durable = &different
				}
			}
			polls, prepares, executes, acks, lookups := 0, 0, 0, 0, 0
			var reusedRequest *hostruntime.OrdinaryResumeDisposalPreparationRequest
			var client *Client
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/ordinary-resume-disposal-next":
					polls++
					var input map[string]string
					json.NewDecoder(r.Body).Decode(&input)
					if input["operation_id"] != q.OperationID || input["command_sha256"] != q.SHA256() {
						t.Error("selection changed")
					}
					next := q
					if mode == "wrong_selection" {
						next.OperationID = strings.Repeat("d", 32)
					}
					json.NewEncoder(w).Encode(map[string]any{"disposal": map[string]any{"checkpoint_id": q.Recovery.Command.Resume.Manifest.CheckpointID, "command": next, "result": remote}})
				case "/v1/nodes/checkpoints/ordinary-resume-disposal-prepare-authorize":
					request := hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
					if mode == "prepare_retry" {
						if reusedRequest == nil {
							copy := request
							reusedRequest = &copy
						} else {
							request = *reusedRequest
							if !request.IssuedAt.Before(now) {
								t.Error("fixture did not refresh grant interval")
							}
						}
					}
					scope := executiongrant.OrdinaryResumeDisposalPrepareScope
					if mode == "wrong_prepare_scope" {
						scope = executiongrant.OrdinaryResumeDisposalScope
						request.ExpiresAt = now.Add(20 * time.Second)
					}
					json.NewEncoder(w).Encode(map[string]any{"request": request, "grant": sign(scope, request.SHA256(), now, request.ExpiresAt)})
				case "/v1/nodes/checkpoints/ordinary-resume-disposal-authorize":
					var e hostruntime.OrdinaryResumeDisposalExecution
					json.NewDecoder(r.Body).Decode(&e)
					hash := e.SHA256()
					if mode == "wrong_execute_binding" {
						hash = strings.Repeat("f", 64)
					}
					json.NewEncoder(w).Encode(map[string]any{"grant": sign(executiongrant.OrdinaryResumeDisposalScope, hash, now, now.Add(20*time.Second))})
				case "/v1/nodes/checkpoints/ordinary-resume-disposal-complete":
					acks++
					var result hostruntime.OrdinaryResumeDisposalResult
					json.NewDecoder(r.Body).Decode(&result)
					records, e := client.readCheckpoints()
					if e != nil {
						t.Error(e)
					}
					saved := records["ordinary-resume-disposal-"+q.SHA256()].OrdinaryResumeDisposal
					if saved == nil || saved.Result == nil || !sameCheckpointJSON(saved.Result, result) {
						t.Error("receipt not durable before acknowledgement")
					}
					if mode == "lost_ack" && acks == 1 {
						http.Error(w, "lost", 503)
						return
					}
					if mode == "wrong_ack" {
						result.QuarantineSHA256 = strings.Repeat("c", 64)
					}
					json.NewEncoder(w).Encode(map[string]any{"disposal": result, "replayed": true})
				default:
					t.Error("unrelated traffic", r.URL.Path)
					http.Error(w, "forbidden", 403)
				}
			}))
			client = open()
			client.cfg.HelperSocket = "/fixture"
			unrelated := retirementNodeFixture(t)
			if e := client.saveCheckpoint(unrelated); e != nil {
				t.Fatal(e)
			}
			runtime := CheckpointRuntime{
				OrdinaryResumeDisposalLookup: func(context.Context, string, hostruntime.OrdinaryResumeDisposalCommand) (hostruntime.OrdinaryResumeDisposalResult, bool, error) {
					lookups++
					if durable != nil {
						return *durable, true, nil
					}
					return hostruntime.OrdinaryResumeDisposalResult{}, false, nil
				},
				OrdinaryResumeDisposalPrepare: func(_ context.Context, _ string, request hostruntime.OrdinaryResumeDisposalPreparationRequest, _ executiongrant.Grant) (hostruntime.OrdinaryResumeDisposalPreparation, error) {
					prepares++
					records, e := client.readCheckpoints()
					if e != nil {
						t.Error(e)
					}
					saved := records["ordinary-resume-disposal-"+q.SHA256()].OrdinaryResumeDisposal
					if saved == nil || saved.Request == nil || saved.Request.SHA256() != request.SHA256() {
						t.Error("request not durable")
					}
					if mode == "prepare_retry" && prepares == 1 {
						return hostruntime.OrdinaryResumeDisposalPreparation{}, errors.New("lost preparation response")
					}
					return ordinaryDisposalNodePreparation(request), nil
				},
				OrdinaryResumeDisposalExecute: func(_ context.Context, _ string, e hostruntime.OrdinaryResumeDisposalExecution, _ executiongrant.Grant) (hostruntime.OrdinaryResumeDisposalResult, error) {
					executes++
					records, err := client.readCheckpoints()
					if err != nil {
						t.Error(err)
					}
					saved := records["ordinary-resume-disposal-"+q.SHA256()]
					if !saved.Intent || !saved.OrdinaryResumeDisposal.ExecutionIntent {
						t.Error("execution intent not durable")
					}
					result := ordinaryDisposalNodeResult(e)
					if mode == "wrong_helper_receipt" {
						result.Preparation.SessionID = strings.Repeat("9", 32)
						result.ExecutionSHA256 = (hostruntime.OrdinaryResumeDisposalExecution{Command: q, Preparation: result.Preparation}).SHA256()
					}
					if mode != "uncertain" {
						durable = &result
					}
					if mode == "lost_helper_response" || mode == "uncertain" {
						return hostruntime.OrdinaryResumeDisposalResult{}, errors.New("transport lost")
					}
					return result, nil
				},
			}
			client.SetCheckpointRuntime(runtime)
			err := client.DeliverOrdinaryResumeDisposal(context.Background(), q.OperationID, q.SHA256())
			// CKP-100: a lost helper response whose receipt is durable is
			// reconciled by one lookup in the same delivery, not by redelivery.
			if (err == nil) != (mode == "lost_helper_response") {
				t.Fatal("first delivery", err)
			}
			if mode == "lost_helper_response" && (lookups != 2 || acks != 1) {
				t.Fatal("lost helper response not reconciled by one lookup", lookups, acks)
			}
			if mode == "prepare_retry" {
				records, e := client.readCheckpoints()
				if e != nil {
					t.Fatal(e)
				}
				pending := records["ordinary-resume-disposal-"+q.SHA256()]
				if pending.Intent || pending.OrdinaryResumeDisposal.ExecutionIntent {
					t.Fatal("preparation loss created mutation intent")
				}
			}
			cfg := client.cfg
			client.Close()
			client, err = OpenHistoricalRecovery(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			client.SetCheckpointRuntime(runtime)
			err = client.DeliverOrdinaryResumeDisposal(context.Background(), q.OperationID, q.SHA256())
			success := mode == "lost_ack" || mode == "lost_helper_response" || mode == "prepare_retry"
			if (err == nil) != success {
				t.Fatal("replay result", err)
			}
			records, err := client.readCheckpoints()
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := records[unrelated.key()]; !ok {
				t.Fatal("unrelated evidence erased")
			}
			if (mode == "uncertain" || mode == "wrong_helper_receipt") && (executes != 1 || prepares != 1 || acks != 0) {
				t.Fatal("uncertain mutation redelivered", executes, prepares, acks)
			}
			if success {
				before := acks
				if err = client.DeliverOrdinaryResumeDisposal(context.Background(), q.OperationID, q.SHA256()); err != nil || acks != before {
					t.Fatal("completed journal redelivered", err)
				}
			}
			if (mode == "remote_missing" || mode == "remote_mismatch") && (executes != 0 || prepares != 0 || acks != 0) {
				t.Fatal("known terminal operation redelivered")
			}
			expectedPrepares := 1
			if mode == "prepare_retry" {
				expectedPrepares = 2
			}
			if success && (executes != 1 || prepares != expectedPrepares || polls != 1) {
				t.Fatal("terminal replay redelivered", executes, prepares, polls)
			}
			if mode == "lost_ack" && lookups != 1 {
				t.Fatal("durable result required new helper lookup")
			}
			if (mode == "wrong_prepare_scope" || mode == "wrong_execute_binding" || mode == "wrong_selection") && executes != 0 {
				t.Fatal("invalid authority executed")
			}
		})
	}
}

func TestOrdinaryDisposalJournalRefusesMixedOrUnboundState(t *testing.T) {
	q := ordinaryDisposalNodeFixture(t)
	s := checkpointState{Version: 1, Phase: "ordinary-resume-disposal", CheckpointID: q.Recovery.Command.Resume.Manifest.CheckpointID, SHA256: q.SHA256(), OrdinaryResumeDisposal: &ordinaryResumeDisposalState{Command: q}}
	if !s.valid() {
		t.Fatal("initial journal invalid")
	}
	for _, mutation := range []string{"mixed", "orphan_intent", "completed", "foreign_hash", "foreign_checkpoint"} {
		t.Run(mutation, func(t *testing.T) {
			copy := s
			switch mutation {
			case "mixed":
				copy.ResumeRetirement = &resumeRetirementState{}
			case "orphan_intent":
				copy.Intent = true
			case "completed":
				copy.Completed = true
			case "foreign_hash":
				copy.SHA256 = strings.Repeat("a", 64)
			case "foreign_checkpoint":
				copy.CheckpointID = strings.Repeat("a", 32)
			}
			if copy.valid() {
				t.Fatal("invalid journal accepted")
			}
		})
	}
}
