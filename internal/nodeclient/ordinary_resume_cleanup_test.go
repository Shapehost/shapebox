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

func ordinaryCleanupNodeFixture(t *testing.T) hostruntime.OrdinaryResumeCleanupCommand {
	d := ordinaryDisposalNodeFixture(t)
	now := time.Now().UTC()
	dq := hostruntime.OrdinaryResumeDisposalPreparationRequest{Version: 1, Command: d, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	dp := ordinaryDisposalNodePreparation(dq)
	dr := ordinaryDisposalNodeResult(hostruntime.OrdinaryResumeDisposalExecution{Command: d, Preparation: dp})
	source := d.Recovery.Command.Resume.Manifest.Source
	c := hostruntime.OrdinaryResumeCleanupCommand{Version: 1, OperationID: strings.Repeat("bd", 16), Disposal: dr, HelperSHA256: d.HelperSHA256, IssuedAt: dr.CompletedAt, StartOperationID: source.DiskOwnerOperationID, StartCommandSHA256: source.StartCommandSHA256, DiskOwnerOperationID: source.DiskOwnerOperationID, ProfileSHA256: source.ProfileSHA256, Checkpoints: []hostruntime.CheckpointPin{{CheckpointID: d.Recovery.Command.Resume.Manifest.CheckpointID, ManifestSHA256: d.Recovery.Command.Resume.ManifestSHA256}}, ChainSHA256: strings.Repeat("c", 64)}
	if !c.Valid() {
		t.Fatal("invalid cleanup fixture")
	}
	return c
}
func ordinaryCleanupNodePreparation(q hostruntime.OrdinaryResumeCleanupPreparationRequest) hostruntime.OrdinaryResumeCleanupPreparation {
	now := time.Now().UTC()
	x := q.Command.Disposal.Preparation.Executor
	x.HelperSHA256 = q.Command.HelperSHA256
	x.ObservedAt = now
	h := q.Command.Disposal.Command.Recovery.Command.Prepared
	return hostruntime.OrdinaryResumeCleanupPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("4", 32), PlanSHA256: strings.Repeat("5", 64), RemainingInventorySHA256: strings.Repeat("6", 64), Executor: x, Amounts: hostruntime.OrdinaryResumeCleanupAmounts{CheckpointCount: len(q.Command.Checkpoints), CheckpointBytes: 4096, SourceCopyCount: len(q.Command.Checkpoints) - 1, OriginalRootBytes: h.RootSize, OriginalDataBytes: h.DataSize}, PreparedAt: now, ExpiresAt: q.ExpiresAt, Repair: q.Repair}
}
func ordinaryCleanupNodeResult(e hostruntime.OrdinaryResumeCleanupExecution) hostruntime.OrdinaryResumeCleanupResult {
	return hostruntime.OrdinaryResumeCleanupResult{Version: 1, Command: e.Command, Preparation: e.Preparation, ExecutionSHA256: e.SHA256(), PlanSHA256: e.Preparation.PlanSHA256, ChainSHA256: e.Command.ChainSHA256, CheckpointArtifactsRemoved: true, SourceCopiesRemoved: true, OriginalOwnerRemoved: true, Removed: e.Preparation.Amounts, CompletedAt: time.Now().UTC()}
}
func TestOrdinaryCleanupDurableSelectedDelivery(t *testing.T) {
	for _, mode := range []string{"lost_ack", "lost_helper_response", "uncertain", "wrong_prepare_scope", "wrong_execute_binding", "wrong_ack", "wrong_selection", "remote_missing", "remote_mismatch", "prepare_retry", "wrong_helper_receipt"} {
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
			var remote *hostruntime.OrdinaryResumeCleanupResult
			if mode == "remote_missing" || mode == "remote_mismatch" {
				now := time.Now().UTC()
				request := hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
				prep := ordinaryCleanupNodePreparation(request)
				result := ordinaryCleanupNodeResult(hostruntime.OrdinaryResumeCleanupExecution{Command: q, Preparation: prep})
				remote = &result
				if mode == "remote_mismatch" {
					different := result
					different.PlanSHA256 = strings.Repeat("c", 64)
					durable = &different
				}
			}
			polls, prepares, executes, acks, lookups := 0, 0, 0, 0, 0
			var reusedRequest *hostruntime.OrdinaryResumeCleanupPreparationRequest
			var client *Client
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-next":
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
					json.NewEncoder(w).Encode(map[string]any{"cleanup": map[string]any{"checkpoint_id": q.Disposal.Command.Recovery.Command.Resume.Manifest.CheckpointID, "command": next, "result": remote}})
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-prepare-authorize":
					request := hostruntime.OrdinaryResumeCleanupPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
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
					scope := executiongrant.OrdinaryResumeCleanupPrepareScope
					if mode == "wrong_prepare_scope" {
						scope = executiongrant.OrdinaryResumeCleanupScope
						request.ExpiresAt = now.Add(20 * time.Second)
					}
					json.NewEncoder(w).Encode(map[string]any{"request": request, "grant": sign(scope, request.SHA256(), now, request.ExpiresAt)})
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-authorize":
					var e hostruntime.OrdinaryResumeCleanupExecution
					json.NewDecoder(r.Body).Decode(&e)
					hash := e.SHA256()
					if mode == "wrong_execute_binding" {
						hash = strings.Repeat("f", 64)
					}
					json.NewEncoder(w).Encode(map[string]any{"grant": sign(executiongrant.OrdinaryResumeCleanupScope, hash, now, now.Add(20*time.Second))})
				case "/v1/nodes/checkpoints/ordinary-resume-cleanup-complete":
					acks++
					var result hostruntime.OrdinaryResumeCleanupResult
					json.NewDecoder(r.Body).Decode(&result)
					records, e := client.readCheckpoints()
					if e != nil {
						t.Error(e)
					}
					saved := records["ordinary-resume-cleanup-"+q.SHA256()].OrdinaryResumeCleanup
					if saved == nil || saved.Result == nil || !sameCheckpointJSON(saved.Result, result) {
						t.Error("receipt not durable before acknowledgement")
					}
					if mode == "lost_ack" && acks == 1 {
						http.Error(w, "lost", 503)
						return
					}
					if mode == "wrong_ack" {
						result.PlanSHA256 = strings.Repeat("c", 64)
					}
					json.NewEncoder(w).Encode(map[string]any{"cleanup": result, "replayed": true})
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
				OrdinaryResumeCleanupLookup: func(context.Context, string, hostruntime.OrdinaryResumeCleanupCommand) (hostruntime.OrdinaryResumeCleanupResult, bool, error) {
					lookups++
					if durable != nil {
						return *durable, true, nil
					}
					return hostruntime.OrdinaryResumeCleanupResult{}, false, nil
				},
				OrdinaryResumeCleanupPrepare: func(_ context.Context, _ string, request hostruntime.OrdinaryResumeCleanupPreparationRequest, _ executiongrant.Grant) (hostruntime.OrdinaryResumeCleanupPreparation, error) {
					prepares++
					records, e := client.readCheckpoints()
					if e != nil {
						t.Error(e)
					}
					saved := records["ordinary-resume-cleanup-"+q.SHA256()].OrdinaryResumeCleanup
					if saved == nil || saved.Request == nil || saved.Request.SHA256() != request.SHA256() {
						t.Error("request not durable")
					}
					if mode == "prepare_retry" && prepares == 1 {
						return hostruntime.OrdinaryResumeCleanupPreparation{}, errors.New("lost preparation response")
					}
					return ordinaryCleanupNodePreparation(request), nil
				},
				OrdinaryResumeCleanupExecute: func(_ context.Context, _ string, e hostruntime.OrdinaryResumeCleanupExecution, _ executiongrant.Grant) (hostruntime.OrdinaryResumeCleanupResult, error) {
					executes++
					records, err := client.readCheckpoints()
					if err != nil {
						t.Error(err)
					}
					saved := records["ordinary-resume-cleanup-"+q.SHA256()]
					if !saved.Intent || !saved.OrdinaryResumeCleanup.ExecutionIntent {
						t.Error("execution intent not durable")
					}
					result := ordinaryCleanupNodeResult(e)
					if mode == "wrong_helper_receipt" {
						result.Preparation.SessionID = strings.Repeat("9", 32)
						result.ExecutionSHA256 = (hostruntime.OrdinaryResumeCleanupExecution{Command: q, Preparation: result.Preparation}).SHA256()
					}
					if mode != "uncertain" {
						durable = &result
					}
					if mode == "lost_helper_response" || mode == "uncertain" {
						return hostruntime.OrdinaryResumeCleanupResult{}, errors.New("transport lost")
					}
					return result, nil
				},
			}
			client.SetCheckpointRuntime(runtime)
			err := client.DeliverOrdinaryResumeCleanup(context.Background(), q.OperationID, q.SHA256())
			// CKP-18: a lost helper response whose receipt is durable is
			// reconciled by lookup in the same delivery, not by redelivery.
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
				pending := records["ordinary-resume-cleanup-"+q.SHA256()]
				if pending.Intent || pending.OrdinaryResumeCleanup.ExecutionIntent {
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
			err = client.DeliverOrdinaryResumeCleanup(context.Background(), q.OperationID, q.SHA256())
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
				if err = client.DeliverOrdinaryResumeCleanup(context.Background(), q.OperationID, q.SHA256()); err != nil || acks != before {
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

func TestOrdinaryCleanupJournalRefusesMixedOrUnboundState(t *testing.T) {
	q := ordinaryCleanupNodeFixture(t)
	s := checkpointState{Version: 1, Phase: "ordinary-resume-cleanup", CheckpointID: q.Disposal.Command.Recovery.Command.Resume.Manifest.CheckpointID, SHA256: q.SHA256(), OrdinaryResumeCleanup: &ordinaryResumeCleanupState{Command: q}}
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
