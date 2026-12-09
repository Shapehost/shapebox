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

func ordinaryRecoveryNodeFixture(t *testing.T) hostruntime.OrdinaryResumeRecoveryCommand {
	old := retirementNodeFixture(t).ResumeRetirement.Command
	r := old.Resume
	r.Manifest.CreatedAt = r.Manifest.CreatedAt.Add(-2 * time.Minute)
	r.ManifestSHA256 = r.Manifest.SHA256()
	r.IssuedAt = r.IssuedAt.Add(-2 * time.Minute)
	owner := old.ExpectedOwnership
	owner.ManifestSHA256 = r.ManifestSHA256
	identity := r.ResumeIdentity()
	owner.Resume = &identity
	owner.SourceExit.ExitedAt = r.Manifest.CreatedAt
	p := hostruntime.PersistentOwnership{Version: 1, Scope: "persistent_linux_ownership", OperationID: r.Identity.OperationID, CommandSHA256: r.SHA256(), ProfileSHA256: r.ProfileSHA256, RuntimeProfileSHA256: r.Manifest.Resources.SHA256(), NetworkMode: r.Manifest.Source.NetworkMode, RuntimeUID: 61001, RuntimeGID: 61001, BootID: r.CurrentCompatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 123, StartTicks: 42}, Work: hostruntime.ObjectIdentity{Device: 1, Inode: 1}, Jail: hostruntime.ObjectIdentity{Device: 1, Inode: 2}, RootDisk: hostruntime.ObjectIdentity{Device: 1, Inode: 3}, DataDisk: hostruntime.ObjectIdentity{Device: 1, Inode: 4}, Cgroup: hostruntime.ObjectIdentity{Device: 2, Inode: 5}, Namespace: hostruntime.ObjectIdentity{Device: 3, Inode: 6}, RootSize: r.Manifest.Artifacts.Root.Bytes, DataSize: r.Manifest.Artifacts.Data.Bytes, PreparedAtUTC: r.IssuedAt.Add(time.Second)}
	hash, _ := p.SHA256()
	l := hostruntime.LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", PreparedSHA256: hash, OperationID: p.OperationID, Process: hostruntime.ProcessIdentity{PID: 124, StartTicks: 44}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 9}, LaunchedAt: p.PreparedAtUTC.Add(time.Second)}
	issued := l.LaunchedAt.Add(time.Second)
	q := hostruntime.OrdinaryResumeRecoveryCommand{Version: 1, OperationID: strings.Repeat("e", 32), Resume: r, ExpectedOwnership: owner, Prepared: p, Launched: l, HistoricalHelperSHA256: old.HistoricalHelperSHA256, HistoricalProvenanceSHA256: old.HistoricalProvenanceSHA256, RecoveryHelperSHA256: strings.Repeat("3", 64), IssuedAt: issued, NotBefore: issued.Add(hostruntime.OrdinaryResumeRecoveryGrantDrain)}
	if !q.Valid() {
		t.Fatal("ordinary recovery fixture invalid", r.Valid(), owner.ValidFor(r.Manifest), p.Validate(), l.Validate(p))
	}
	return q
}
func ordinaryRecoveryNodePreparation(q hostruntime.OrdinaryResumeRecoveryPreparationRequest) hostruntime.OrdinaryResumeRecoveryPreparation {
	now := time.Now().UTC()
	return hostruntime.OrdinaryResumeRecoveryPreparation{Version: 1, CommandSHA256: q.Command.SHA256(), RequestSHA256: q.SHA256(), SessionID: strings.Repeat("4", 32), InventorySHA256: strings.Repeat("5", 64), SourceEvidenceSHA256: strings.Repeat("6", 64), Executor: hostruntime.OrdinaryResumeRecoveryExecutor{Version: 1, HostBootID: q.Command.Prepared.BootID, Process: hostruntime.ProcessIdentity{PID: 125, StartTicks: 46}, Executable: hostruntime.ObjectIdentity{Device: 1, Inode: 10}, HelperSHA256: q.Command.RecoveryHelperSHA256, ObservedAt: now}, PreparedAt: now, ExpiresAt: q.ExpiresAt}
}
func ordinaryRecoveryNodeResult(e hostruntime.OrdinaryResumeRecoveryExecution) hostruntime.OrdinaryResumeRecoveryResult {
	return hostruntime.OrdinaryResumeRecoveryResult{Version: 1, Command: e.Command, Preparation: e.Preparation, ExecutionSHA256: e.SHA256(), FenceSHA256: e.Command.FenceSHA256(), ProcessInventorySHA256: strings.Repeat("a", 64), ResourceInventorySHA256: strings.Repeat("b", 64), OriginalExecutorsAbsent: true, ResourcesDrained: true, PayloadPreserved: true, CompletedAt: time.Now().UTC()}
}

func TestOrdinaryRecoveryDurableSelectedDelivery(t *testing.T) {
	for _, mode := range []string{"lost_ack", "lost_helper_response", "uncertain", "wrong_prepare_scope", "wrong_execute_binding", "wrong_ack", "wrong_selection", "remote_missing", "remote_mismatch", "prepare_retry", "wrong_helper_receipt"} {
		t.Run(mode, func(t *testing.T) {
			q := ordinaryRecoveryNodeFixture(t)
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			sign := func(scope, hash string, now, until time.Time) executiongrant.Grant {
				g, e := signer.SignCheckpoint(scope, hash, q.Resume.Manifest.Source.NodeID, q.Resume.Identity.NodeGenerationSHA256, q.OperationID, now, until)
				if e != nil {
					t.Fatal(e)
				}
				return g
			}
			var durable *hostruntime.OrdinaryResumeRecoveryResult
			var remote *hostruntime.OrdinaryResumeRecoveryResult
			if mode == "remote_missing" || mode == "remote_mismatch" {
				now := time.Now().UTC()
				request := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
				prep := ordinaryRecoveryNodePreparation(request)
				result := ordinaryRecoveryNodeResult(hostruntime.OrdinaryResumeRecoveryExecution{Command: q, Preparation: prep})
				remote = &result
				if mode == "remote_mismatch" {
					different := result
					different.ProcessInventorySHA256 = strings.Repeat("c", 64)
					durable = &different
				}
			}
			polls, prepares, executes, acks, lookups := 0, 0, 0, 0, 0
			var reusedRequest *hostruntime.OrdinaryResumeRecoveryPreparationRequest
			var client *Client
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/ordinary-resume-recovery-next":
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
					json.NewEncoder(w).Encode(map[string]any{"recovery": map[string]any{"checkpoint_id": q.Resume.Manifest.CheckpointID, "command": next, "result": remote}})
				case "/v1/nodes/checkpoints/ordinary-resume-recovery-prepare-authorize":
					request := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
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
					scope := executiongrant.OrdinaryResumeRecoveryPrepareScope
					if mode == "wrong_prepare_scope" {
						scope = executiongrant.OrdinaryResumeRecoveryScope
						request.ExpiresAt = now.Add(20 * time.Second)
					}
					json.NewEncoder(w).Encode(map[string]any{"request": request, "grant": sign(scope, request.SHA256(), now, request.ExpiresAt)})
				case "/v1/nodes/checkpoints/ordinary-resume-recovery-authorize":
					var e hostruntime.OrdinaryResumeRecoveryExecution
					json.NewDecoder(r.Body).Decode(&e)
					hash := e.SHA256()
					if mode == "wrong_execute_binding" {
						hash = strings.Repeat("f", 64)
					}
					json.NewEncoder(w).Encode(map[string]any{"grant": sign(executiongrant.OrdinaryResumeRecoveryScope, hash, now, now.Add(20*time.Second))})
				case "/v1/nodes/checkpoints/ordinary-resume-recovery-complete":
					acks++
					var result hostruntime.OrdinaryResumeRecoveryResult
					json.NewDecoder(r.Body).Decode(&result)
					records, e := client.readCheckpoints()
					if e != nil {
						t.Error(e)
					}
					saved := records["ordinary-resume-recovery-"+q.SHA256()].OrdinaryResumeRecovery
					if saved == nil || saved.Result == nil || !sameCheckpointJSON(saved.Result, result) {
						t.Error("receipt not durable before acknowledgement")
					}
					if mode == "lost_ack" && acks == 1 {
						http.Error(w, "lost", 503)
						return
					}
					if mode == "wrong_ack" {
						result.ProcessInventorySHA256 = strings.Repeat("c", 64)
					}
					json.NewEncoder(w).Encode(map[string]any{"recovery": result, "replayed": true})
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
				OrdinaryResumeRecoveryLookup: func(context.Context, string, hostruntime.OrdinaryResumeRecoveryCommand) (hostruntime.OrdinaryResumeRecoveryResult, bool, error) {
					lookups++
					if durable != nil {
						return *durable, true, nil
					}
					return hostruntime.OrdinaryResumeRecoveryResult{}, false, nil
				},
				OrdinaryResumeRecoveryPrepare: func(_ context.Context, _ string, request hostruntime.OrdinaryResumeRecoveryPreparationRequest, _ executiongrant.Grant) (hostruntime.OrdinaryResumeRecoveryPreparation, error) {
					prepares++
					records, e := client.readCheckpoints()
					if e != nil {
						t.Error(e)
					}
					saved := records["ordinary-resume-recovery-"+q.SHA256()].OrdinaryResumeRecovery
					if saved == nil || saved.Request == nil || saved.Request.SHA256() != request.SHA256() {
						t.Error("request not durable")
					}
					if mode == "prepare_retry" && prepares == 1 {
						return hostruntime.OrdinaryResumeRecoveryPreparation{}, errors.New("lost preparation response")
					}
					return ordinaryRecoveryNodePreparation(request), nil
				},
				OrdinaryResumeRecoveryExecute: func(_ context.Context, _ string, e hostruntime.OrdinaryResumeRecoveryExecution, _ executiongrant.Grant) (hostruntime.OrdinaryResumeRecoveryResult, error) {
					executes++
					records, err := client.readCheckpoints()
					if err != nil {
						t.Error(err)
					}
					saved := records["ordinary-resume-recovery-"+q.SHA256()]
					if !saved.Intent || !saved.OrdinaryResumeRecovery.ExecutionIntent {
						t.Error("execution intent not durable")
					}
					result := ordinaryRecoveryNodeResult(e)
					if mode == "wrong_helper_receipt" {
						result.Preparation.SessionID = strings.Repeat("9", 32)
						result.ExecutionSHA256 = (hostruntime.OrdinaryResumeRecoveryExecution{Command: q, Preparation: result.Preparation}).SHA256()
					}
					if mode != "uncertain" {
						durable = &result
					}
					if mode == "lost_helper_response" || mode == "uncertain" {
						return hostruntime.OrdinaryResumeRecoveryResult{}, errors.New("transport lost")
					}
					return result, nil
				},
			}
			client.SetCheckpointRuntime(runtime)
			err := client.DeliverOrdinaryResumeRecovery(context.Background(), q.OperationID, q.SHA256())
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
				pending := records["ordinary-resume-recovery-"+q.SHA256()]
				if pending.Intent || pending.OrdinaryResumeRecovery.ExecutionIntent {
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
			err = client.DeliverOrdinaryResumeRecovery(context.Background(), q.OperationID, q.SHA256())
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
				if err = client.DeliverOrdinaryResumeRecovery(context.Background(), q.OperationID, q.SHA256()); err != nil || acks != before {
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

func TestOrdinaryRecoveryJournalRefusesMixedOrUnboundState(t *testing.T) {
	q := ordinaryRecoveryNodeFixture(t)
	s := checkpointState{Version: 1, Phase: "ordinary-resume-recovery", CheckpointID: q.Resume.Manifest.CheckpointID, SHA256: q.SHA256(), OrdinaryResumeRecovery: &ordinaryResumeRecoveryState{Command: q}}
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
