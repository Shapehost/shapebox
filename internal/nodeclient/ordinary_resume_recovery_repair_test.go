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

func TestOrdinaryRepairDurableGenerationDelivery(t *testing.T) {
	for _, mode := range []string{"lost_ack", "lost_execute_response", "prior_terminal", "uncertain", "wrong_scope", "foreign_prior", "remote_terminal_missing"} {
		t.Run(mode, func(t *testing.T) {
			base := ordinaryRecoveryNodeFixture(t)
			now := time.Now().UTC()
			originalRequest := hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: base, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			originalPrep := ordinaryRecoveryNodePreparation(originalRequest)
			original := hostruntime.OrdinaryResumeRecoveryExecution{Command: base, Preparation: originalPrep}
			prior := checkpointState{Version: 1, Phase: "ordinary-resume-recovery", CheckpointID: base.Resume.Manifest.CheckpointID, SHA256: base.SHA256(), Intent: true, OrdinaryResumeRecovery: &ordinaryResumeRecoveryState{Command: base, Request: &originalRequest, Preparation: &originalPrep, ExecutionIntent: true}}
			q := hostruntime.OrdinaryResumeRecoveryRepairCommand{Version: 1, Sequence: 1, RepairID: strings.Repeat("8", 32), Command: base, PriorExecutionSHA256: original.SHA256(), IssuedAt: base.NotBefore, NotBefore: base.NotBefore.Add(hostruntime.OrdinaryResumeRecoveryGrantDrain)}
			if mode == "foreign_prior" {
				q.PriorExecutionSHA256 = strings.Repeat("f", 64)
			}
			if !q.Valid() || !prior.valid() {
				t.Fatal("repair fixture invalid")
			}
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			sign := func(scope, hash string, now, until time.Time) executiongrant.Grant {
				g, e := signer.SignCheckpoint(scope, hash, base.Resume.Manifest.Source.NodeID, base.Resume.Identity.NodeGenerationSHA256, q.RepairID, now, until)
				if e != nil {
					t.Error(e)
				}
				return g
			}
			var terminal *hostruntime.OrdinaryResumeRecoveryResult
			var durable *hostruntime.OrdinaryResumeRecoveryRepairResult
			if mode == "prior_terminal" {
				r := ordinaryRecoveryNodeResult(original)
				terminal = &r
			}
			var remote *hostruntime.OrdinaryResumeRecoveryResult
			if mode == "remote_terminal_missing" {
				r := ordinaryRecoveryNodeResult(original)
				remote = &r
			}
			polls, prepares, executes, acks, lookups, repairLookups := 0, 0, 0, 0, 0, 0
			var client *Client
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-next":
					polls++
					json.NewEncoder(w).Encode(map[string]any{"repair": map[string]any{"checkpoint_id": base.Resume.Manifest.CheckpointID, "command": q, "terminal": remote}})
				case "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-prepare-authorize":
					request := hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest{Version: 1, Repair: q, Request: hostruntime.OrdinaryResumeRecoveryPreparationRequest{Version: 1, Command: base, IssuedAt: now, ExpiresAt: now.Add(20 * time.Second)}}
					scope := executiongrant.OrdinaryResumeRecoveryRepairPrepareScope
					if mode == "wrong_scope" {
						scope = executiongrant.OrdinaryResumeRecoveryPrepareScope
					}
					json.NewEncoder(w).Encode(map[string]any{"request": request, "grant": sign(scope, request.SHA256(), now, request.Request.ExpiresAt)})
				case "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-authorize":
					var e hostruntime.OrdinaryResumeRecoveryRepairExecution
					json.NewDecoder(r.Body).Decode(&e)
					json.NewEncoder(w).Encode(map[string]any{"grant": sign(executiongrant.OrdinaryResumeRecoveryRepairScope, e.SHA256(), now, e.Preparation.Preparation.ExpiresAt)})
				case "/v1/nodes/checkpoints/ordinary-resume-recovery-repair-complete":
					acks++
					records, e := client.readCheckpoints()
					if e != nil {
						t.Error(e)
					}
					record := records["ordinary-resume-recovery-repair-"+q.SHA256()]
					if record.OrdinaryRecoveryRepair == nil || record.OrdinaryRecoveryRepair.Result == nil {
						t.Error("repair result not saved before ack")
					}
					if mode == "lost_ack" && acks == 1 {
						http.Error(w, "lost", 503)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"repair": durable, "replayed": true})
				case "/v1/nodes/checkpoints/ordinary-resume-recovery-complete":
					acks++
					json.NewEncoder(w).Encode(map[string]any{"recovery": terminal, "replayed": true})
				default:
					t.Error("unrelated traffic", r.URL.Path)
					http.Error(w, "forbidden", 403)
				}
			}))
			client = open()
			client.cfg.HelperSocket = "/fixture"
			if e := client.saveCheckpoint(prior); e != nil {
				t.Fatal(e)
			}
			runtime := CheckpointRuntime{
				OrdinaryResumeRecoveryLookup: func(context.Context, string, hostruntime.OrdinaryResumeRecoveryCommand) (hostruntime.OrdinaryResumeRecoveryResult, bool, error) {
					lookups++
					if terminal != nil {
						return *terminal, true, nil
					}
					return hostruntime.OrdinaryResumeRecoveryResult{}, false, nil
				},
				OrdinaryRecoveryRepairLookup: func(context.Context, string, hostruntime.OrdinaryResumeRecoveryRepairCommand) (hostruntime.OrdinaryResumeRecoveryRepairResult, bool, error) {
					repairLookups++
					if durable != nil {
						return *durable, true, nil
					}
					return hostruntime.OrdinaryResumeRecoveryRepairResult{}, false, nil
				},
				OrdinaryRecoveryRepairPrepare: func(_ context.Context, _ string, request hostruntime.OrdinaryResumeRecoveryRepairPreparationRequest, _ executiongrant.Grant) (hostruntime.OrdinaryResumeRecoveryRepairPreparation, error) {
					prepares++
					return hostruntime.OrdinaryResumeRecoveryRepairPreparation{Version: 1, RepairSHA256: q.SHA256(), RequestSHA256: request.SHA256(), Preparation: ordinaryRecoveryNodePreparation(request.Request)}, nil
				},
				OrdinaryRecoveryRepairExecute: func(_ context.Context, _ string, e hostruntime.OrdinaryResumeRecoveryRepairExecution, _ executiongrant.Grant) (hostruntime.OrdinaryResumeRecoveryRepairResult, error) {
					executes++
					records, err := client.readCheckpoints()
					if err != nil {
						t.Error(err)
					}
					record := records["ordinary-resume-recovery-repair-"+q.SHA256()]
					if !record.Intent || !record.OrdinaryRecoveryRepair.ExecutionIntent {
						t.Error("repair execution intent not saved")
					}
					result := hostruntime.OrdinaryResumeRecoveryRepairResult{Version: 1, Execution: e, Recovery: ordinaryRecoveryNodeResult(e.OrdinaryExecution())}
					if mode != "uncertain" {
						durable = &result
						terminal = &result.Recovery
					}
					if mode == "uncertain" || mode == "lost_execute_response" {
						return hostruntime.OrdinaryResumeRecoveryRepairResult{}, errors.New("transport lost")
					}
					return result, nil
				},
			}
			client.SetCheckpointRuntime(runtime)
			err := client.DeliverOrdinaryRecoveryRepair(context.Background(), q.RepairID, q.SHA256())
			// CKP-100: a lost execute response whose repair receipt is durable
			// is reconciled by one repair lookup in the same delivery.
			if (err == nil) != (mode == "prior_terminal" || mode == "lost_execute_response") {
				t.Fatal("first delivery", err)
			}
			if mode == "lost_execute_response" && (repairLookups != 1 || acks != 1) {
				t.Fatal("lost execute response not reconciled by one lookup", repairLookups, acks)
			}
			cfg := client.cfg
			client.Close()
			client, err = OpenHistoricalRecovery(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			client.SetCheckpointRuntime(runtime)
			err = client.DeliverOrdinaryRecoveryRepair(context.Background(), q.RepairID, q.SHA256())
			success := mode == "lost_ack" || mode == "lost_execute_response" || mode == "prior_terminal"
			if (err == nil) != success {
				t.Fatal("repair restart result", err)
			}
			records, err := client.readCheckpoints()
			if err != nil {
				t.Fatal(err)
			}
			if !sameCheckpointJSON(records[prior.key()], prior) {
				t.Fatal("original intent rewritten")
			}
			if mode == "uncertain" && (executes != 1 || prepares != 1 || acks != 0) {
				t.Fatal("uncertain repair automatically repeated")
			}
			if mode == "uncertain" {
				oldKey := "ordinary-resume-recovery-repair-" + q.SHA256()
				old := records[oldKey]
				x := old.OrdinaryRecoveryRepair
				previous := hostruntime.OrdinaryResumeRecoveryRepairExecution{Repair: x.Command, Preparation: *x.Preparation}
				q.PriorRepairID, q.PriorExecutionSHA256 = q.RepairID, previous.SHA256()
				q.RepairID = strings.Repeat("9", 32)
				q.Sequence = 2
				q.IssuedAt = q.IssuedAt.Add(time.Second)
				q.NotBefore = q.IssuedAt.Add(hostruntime.OrdinaryResumeRecoveryGrantDrain)
				mode = "explicit_next_generation"
				if err = client.DeliverOrdinaryRecoveryRepair(context.Background(), q.RepairID, q.SHA256()); err != nil {
					t.Fatal("explicit next generation", err)
				}
				updated, e := client.readCheckpoints()
				if e != nil || !sameCheckpointJSON(updated[oldKey], old) || !sameCheckpointJSON(updated[prior.key()], prior) {
					t.Fatal("prior journal mutated", e)
				}
				if executes != 2 || prepares != 2 || acks != 1 {
					t.Fatal("explicit repair delivery counts", executes, prepares, acks)
				}
			}
			if mode == "prior_terminal" && (executes != 0 || prepares != 0 || acks != 1) {
				t.Fatal("prior terminal lost precedence")
			}
			if (mode == "foreign_prior" || mode == "wrong_scope" || mode == "remote_terminal_missing") && executes != 0 {
				t.Fatal("invalid repair executed")
			}
			if mode == "lost_ack" && lookups != 1 {
				t.Fatal("durable repair result required fresh authority")
			}
			if success && polls != 1 {
				t.Fatal("completed selected repair repolled")
			}
		})
	}
}
