package nodeclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func transitionNodeCommand(t *testing.T) (machines.Command, hostruntime.TransitionResumeResult) {
	collect, _ := transitiontest.Collect()
	q := collect.Resume.Command
	a := q.Evidence.Target.Qualification.Artifacts
	src := &q.Manifest.Source
	src.KernelSHA256 = a.Kernel
	src.RootFSSHA256 = a.RootFS
	src.DataDiskSHA256 = a.DataDisk
	src.InitrdSHA256 = a.Initrd
	src.FirecrackerSHA256 = a.Firecracker
	src.JailerSHA256 = a.Jailer
	q.ManifestSHA256 = q.Manifest.SHA256()
	q.PriorOwnership.ManifestSHA256 = q.ManifestSHA256
	for i := range q.PriorOwnership.RetiredAttempts {
		q.PriorOwnership.RetiredAttempts[i].ManifestSHA256 = q.ManifestSHA256
	}
	q.Identity.PreviousRetirementSHA256 = q.PriorOwnership.RetiredAttempts[len(q.PriorOwnership.RetiredAttempts)-1].SHA256()
	q.Proof.ManifestSHA256 = q.ManifestSHA256
	q.Proof.PriorOwnershipSHA256 = checkpoint.OwnershipSHA256(q.PriorOwnership)
	q.Evidence.ManifestSHA256 = q.ManifestSHA256
	q.Evidence.ExpectedOwnershipSHA256 = q.Proof.PriorOwnershipSHA256
	q.Proof.EvidenceSHA256 = q.Evidence.SHA256()
	m := q.Manifest
	shape := m.Resources
	prior := q.PriorOwnership.RetiredAttempts[len(q.PriorOwnership.RetiredAttempts)-1].Resume
	artifacts, _ := json.Marshal(q.Evidence.Target.Qualification.Artifacts)
	c := machines.Command{Version: 7, Action: "machine.checkpoint-transition", MachineID: m.Source.MachineID, NodeID: m.Source.NodeID, OperationID: q.Identity.OperationID, AssignmentID: q.Identity.AssignmentID, Epoch: 1, Generation: q.Identity.MachineGeneration, NodeGeneration: q.Identity.NodeGenerationSHA256, PreviousOperationID: prior.OperationID, PreviousCommandSHA256: prior.CommandSHA256, DiskOwnerOperationID: m.Source.DiskOwnerOperationID, Artifacts: artifacts, ReservedVCPUs: shape.VCPUs, ReservedMemoryMiB: shape.MemoryMiB + shape.OverheadMiB, ReservedDiskMiB: shape.DiskBudgetMiB(), Template: machines.TemplateSpec{Name: "transition", Pool: "lab", ArtifactPolicyID: q.TargetArtifactPolicyID, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: shape.SnapshotMiB, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256()}, CheckpointTransition: &q}
	q.MachineCommandSHA256 = c.MachineCommandPreimageSHA256()
	result := collect.Resume
	result.Command = q
	result.Runtime.CommandSHA256 = q.SHA256()
	result.Status.CommandSHA256 = q.SHA256()
	if !c.Valid() || !result.ValidFor(q) || c.NodeID != commandTestNode {
		t.Fatal("invalid transition node fixture", c.Valid(), result.ValidFor(q), c.NodeID, c.Template.ValidRuntimeProfile(), c.Template.EffectiveNetworkMode(), q.Manifest.Source.NetworkMode, c.Template.EffectiveRuntimeProfile() == q.Manifest.Resources, c.Epoch, q.Identity.AssignmentEpoch, c.Generation, q.Identity.MachineGeneration, string(c.Artifacts))
	}
	return c, result
}
func transitionTestDigest(v any) string {
	b, _ := json.Marshal(v)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
func TestTransitionResumeDurableDelivery(t *testing.T) {
	for _, mode := range []string{"fresh", "lost_authorization", "expired_authorization", "lost_inbox_ack", "lost_helper", "missing_helper_receipt", "lost_completion", "wrong_scope", "wrong_selection"} {
		t.Run(mode, func(t *testing.T) {
			command, base := transitionNodeCommand(t)
			q := *command.CheckpointTransition
			key, _ := executiongrant.GenerateKey()
			signer, _ := executiongrant.NewSigner(key)
			var issued *executiongrant.Grant
			var execution hostruntime.TransitionResumeExecution
			var durable *hostruntime.TransitionResumeResult
			prepares, authorizes, executes, completions, acks := 0, 0, 0, 0, 0
			var client *Client
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				send := func(v any) { json.NewEncoder(w).Encode(v) }
				switch r.URL.Path {
				case "/v1/nodes/commands/observe":
					var observed machines.RuntimeObservation
					if json.NewDecoder(r.Body).Decode(&observed) != nil || !sameCheckpointJSON(observed.Status, durable.Status) {
						t.Error("invalid current inspection")
					}
					send(map[string]any{"receipt": reportReceipt(observed, command)})
				case "/v1/nodes/checkpoints/transition-resume-select":
					send(map[string]any{"checkpoint": machines.TransitionOperation{CheckpointID: q.Manifest.CheckpointID, Command: command, Result: func() *hostruntime.TransitionResumeResult {
						if completions > 0 {
							return durable
						}
						return nil
					}()}})
				case "/v1/nodes/checkpoints/transition-resume-prepare-authorize":
					now := time.Now().UTC().Add(-time.Minute)
					request := hostruntime.TransitionResumePreparationRequest{Version: 1, Command: q, IssuedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
					g, e := signer.SignCheckpoint(executiongrant.CheckpointTransitionPrepareScope, request.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, now, request.ExpiresAt)
					if e != nil {
						t.Error(e)
					}
					send(map[string]any{"request": request, "grant": g})
				case "/v1/nodes/checkpoints/transition-resume-authorization-lookup":
					send(map[string]any{"found": issued != nil, "grant": issued})
				case "/v1/nodes/checkpoints/transition-resume-authorize":
					authorizes++
					if json.NewDecoder(r.Body).Decode(&execution) != nil {
						t.Error("execution decode")
					}
					records, e := client.readCheckpointInventoryMode(false, false)
					if e != nil {
						t.Error(e)
					}
					for _, s := range records {
						if s.TransitionResume.Execution == nil || s.TransitionResume.Execution.SHA256() != execution.SHA256() {
							t.Error("missing durable exact issuance intent")
						}
					}
					now := time.Now().UTC()
					if mode == "expired_authorization" {
						now = now.Add(-31 * time.Second)
					}
					scope := executiongrant.CheckpointTransitionResumeScope
					if mode == "wrong_scope" {
						scope = executiongrant.CheckpointTransitionTerminalScope
					}
					g, e := signer.SignCheckpoint(scope, execution.SHA256(), command.NodeID, command.NodeGeneration, command.OperationID, now, now.Add(30*time.Second))
					if e != nil {
						t.Error(e)
					}
					issued = &g
					if mode == "lost_authorization" || mode == "expired_authorization" {
						http.Error(w, "lost", 503)
						return
					}
					send(map[string]any{"grant": g})
				case "/v1/nodes/commands/ack":
					acks++
					if mode == "lost_inbox_ack" && acks == 1 {
						http.Error(w, "lost", 503)
						return
					}
					send(machines.CommandReceipt{Scope: "assignment_received", OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), ReceivedAt: time.Now().UTC()})
				case "/v1/nodes/checkpoints/transition-resume-complete":
					completions++
					var got hostruntime.TransitionResumeResult
					if json.NewDecoder(r.Body).Decode(&got) != nil || durable == nil || !sameCheckpointJSON(got, *durable) {
						t.Error("changed receipt")
					}
					if mode == "lost_completion" && completions == 1 {
						http.Error(w, "lost", 503)
						return
					}
					send(map[string]any{"checkpoint": machines.TransitionOperation{CheckpointID: q.Manifest.CheckpointID, Command: command, Result: &got}, "replayed": true})
				default:
					t.Error("unexpected authority", r.URL.Path)
					http.Error(w, "unexpected", 500)
				}
			}))
			runtime := CheckpointRuntime{TransitionResumePrepare: func(_ context.Context, _ string, request hostruntime.TransitionResumePreparationRequest, _ executiongrant.Grant) (hostruntime.TransitionResumePreparation, error) {
				prepares++
				e := q.Evidence
				return hostruntime.TransitionResumePreparation{Version: 1, CommandSHA256: q.SHA256(), RequestSHA256: request.SHA256(), SessionID: strings.Repeat("d", 32), SourceProvenanceSHA256: e.Source.ProvenanceSHA256, TargetProvenanceSHA256: e.Target.ProvenanceSHA256, CurrentRootSHA256: transitionTestDigest(e.Target.Root), CurrentLaneSHA256: e.TargetNodeGenerationSHA256, PayloadInventorySHA256: strings.Repeat("e", 64), PreparedAt: request.IssuedAt, ExpiresAt: request.ExpiresAt}, nil
			}, TransitionResumeLookup: func(context.Context, string, hostruntime.TransitionResumeCommand) (hostruntime.TransitionResumeResult, bool, error) {
				if durable != nil {
					return *durable, true, nil
				}
				return hostruntime.TransitionResumeResult{}, false, nil
			}, TransitionResumeExecute: func(_ context.Context, _ string, a hostruntime.TransitionExecutionAuthorization) (hostruntime.TransitionResumeResult, error) {
				executes++
				records, e := client.readCheckpointInventoryMode(false, false)
				if e != nil {
					t.Error(e)
				}
				for _, s := range records {
					if !s.Intent || s.TransitionResume.Authority == nil || !sameCheckpointJSON(*s.TransitionResume.Authority, a) {
						t.Error("launch preceded durable authorization/intent")
					}
				}
				commands, receipts, e := client.readCommandInbox(filepath.Join(client.cfg.StateDirectory, "command-inbox"))
				if e != nil || commands[command.OperationID].SHA256() != command.SHA256() || !validCommandReceipt(receipts[command.OperationID], command) {
					t.Error("launch preceded lifecycle inbox", e)
				}
				result := base
				result.ExecutionSHA256 = a.Execution.SHA256()
				result.Status.StartedAt = time.Now().UTC()
				result.CompletedAt = result.Status.StartedAt
				durable = &result
				if mode == "missing_helper_receipt" {
					durable = nil
					return hostruntime.TransitionResumeResult{}, errors.New("uncertain launch")
				}
				if mode == "lost_helper" {
					return hostruntime.TransitionResumeResult{}, errors.New("lost reply")
				}
				return result, nil
			}}
			client = open()
			client.cfg.HelperSocket = "/fixture"
			client.SetCheckpointRuntime(runtime)
			hash := command.SHA256()
			if mode == "wrong_selection" {
				hash = strings.Repeat("f", 64)
			}
			err := client.DeliverTransitionResume(context.Background(), q.Manifest.CheckpointID, hash)
			if mode != "fresh" && mode != "wrong_scope" && mode != "wrong_selection" {
				if err == nil {
					t.Fatal("lost reply hidden")
				}
				client.Close()
				client = open()
				client.cfg.HelperSocket = "/fixture"
				client.SetCheckpointRuntime(runtime)
				err = client.DeliverTransitionResume(context.Background(), q.Manifest.CheckpointID, hash)
			}
			defer client.Close()
			if mode == "expired_authorization" || mode == "missing_helper_receipt" || mode == "wrong_scope" || mode == "wrong_selection" {
				if err == nil {
					t.Fatal("unsafe execution accepted")
				}
				want := 0
				if mode == "missing_helper_receipt" {
					want = 1
				}
				if executes != want || completions != 0 {
					t.Fatal("unsafe mutation", executes, completions)
				}
				if mode == "expired_authorization" {
					records, _ := client.readCheckpointInventoryMode(false, false)
					for _, s := range records {
						if s.TransitionResume.Authority == nil || s.Intent {
							t.Fatal("expired authority not retained without intent")
						}
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if executes != 1 || authorizes != 1 || prepares != 1 {
				t.Fatal("repeated launch or issuance", executes, authorizes, prepares)
			}
			records, err := client.readCheckpointInventoryMode(false, false)
			if err != nil {
				t.Fatal(err)
			}
			for _, s := range records {
				if !s.Completed {
					t.Fatal("completion not durable")
				}
			}
			// A completed local cache is disposable; exact CP completion replay must
			// restore bookkeeping without another preparation or launch.
			if err = client.compactCheckpointRecords(records, func(s checkpointState) bool { return s.Completed }); err != nil {
				t.Fatal(err)
			}
			if err = client.DeliverTransitionResume(context.Background(), q.Manifest.CheckpointID, command.SHA256()); err != nil {
				t.Fatal("replay after compaction", err)
			}
			if executes != 1 || authorizes != 1 || prepares != 1 {
				t.Fatal("cache compaction relaunched")
			}
			// Generic start remains closed even though the complete typed command is now
			// available for ordinary inspect/stop/successor lifecycle reconciliation.
			if _, err = client.RuntimeCommand(context.Background(), command.OperationID, "start"); err == nil {
				t.Fatal("generic v7 launch opened")
			}
			client.SetRuntimeHelpers(nil, func(context.Context, string, string) (hostruntime.PersistentStatus, error) {
				return durable.Status, nil
			}, nil)
			if _, err = client.RuntimeCommand(context.Background(), command.OperationID, "inspect"); err != nil {
				t.Fatal("ordinary inspection unavailable", err)
			}
		})
	}
}

func TestTransitionTerminalCacheCompactionIsExact(t *testing.T) {
	command, _ := transitionNodeCommand(t)
	q := *command.CheckpointTransition
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("compaction requested authority")
		http.Error(w, "unexpected", 500)
	}))
	client := open()
	defer client.Close()
	launch := checkpointState{Version: 1, Phase: "transition-resume", CheckpointID: q.Manifest.CheckpointID, SHA256: command.SHA256(), TransitionResume: &transitionResumeState{Command: command}}
	other := transitiontest.Terminal()
	unrelated := checkpointState{Version: 1, Phase: "transition-terminal", CheckpointID: other.Resume.Manifest.CheckpointID, SHA256: other.SHA256(), TransitionTerminal: &transitionTerminalState{Command: other}}
	if err := client.saveCheckpoint(launch); err != nil {
		t.Fatal(err)
	}
	if err := client.saveCheckpoint(unrelated); err != nil {
		t.Fatal(err)
	}
	// A different original manifest/command does not retire this delivery cache.
	if err := client.retireTransitionLaunchJournal(other.Resume); err != nil {
		t.Fatal(err)
	}
	records, err := client.readCheckpointInventoryMode(false, false)
	if err != nil || len(records) != 2 {
		t.Fatal("foreign launch cache removed", err)
	}
	if err = client.retireTransitionLaunchJournal(q); err != nil {
		t.Fatal(err)
	}
	records, err = client.readCheckpointInventoryMode(false, false)
	if err != nil || len(records) != 1 || records[unrelated.key()].SHA256 != other.SHA256() {
		t.Fatal("unrelated journal removed", err)
	}
	if err = client.retireTransitionLaunchJournal(q); err != nil {
		t.Fatal("compaction replay", err)
	}
}
