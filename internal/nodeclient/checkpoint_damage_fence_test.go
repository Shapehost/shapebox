package nodeclient

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/transitiontest"
)

// CKP-10 slice S2: the node delivers a pending damage fence from its own
// queue: an exact grant, the helper fence (or one lookup after a lost
// response), and the CP completion. A control plane without the route is
// ignored; nothing is journaled on the node.
func TestCheckpointDamageFenceDelivery(t *testing.T) {
	for _, scenario := range []string{"fenced", "idle", "cp_unsupported", "no_helper", "wrong_scope", "wrong_operation", "expired_grant", "foreign_node", "delivered_result", "lost_response", "lost_response_not_found", "invalid_receipt", "changed_ack"} {
		t.Run(scenario, func(t *testing.T) {
			command, resume := checkpointLifecycleFixture(t)
			cmd, result := transitiontest.DamageFence(resume.Command, strings.Repeat("d", 32), strings.Repeat("f4", 16))
			op := machines.CheckpointDamageFenceOperation{CheckpointID: resume.Command.Manifest.CheckpointID, MachineID: strings.Repeat("1", 32), NodeID: resume.Command.Manifest.Source.NodeID, OperationID: cmd.OperationID, CommandSHA256: cmd.SHA256(), Command: cmd}
			switch scenario {
			case "foreign_node":
				op.NodeID = "node-z"
			case "delivered_result":
				// A pending fence never carries a receipt.
				done := result
				op.Result = &done
			}
			requests := map[string]int{}
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests[r.URL.Path]++
				now := time.Now().UTC()
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/damage-fence-next":
					switch scenario {
					case "cp_unsupported":
						http.Error(w, "not found", 404)
					case "idle":
						json.NewEncoder(w).Encode(map[string]any{"fence": nil})
					default:
						json.NewEncoder(w).Encode(map[string]any{"fence": op})
					}
				case "/v1/nodes/checkpoints/damage-fence-authorize":
					g := executiongrant.Payload{Version: 1, Scope: executiongrant.CheckpointDamageFenceScope, CommandSHA256: cmd.SHA256(), NodeID: op.NodeID, NodeGenerationSHA256: cmd.Resume().Identity.NodeGenerationSHA256, OperationID: cmd.OperationID, IssuedAt: now, ExpiresAt: now.Add(30 * time.Second)}
					switch scenario {
					case "wrong_scope":
						g.Scope = executiongrant.CheckpointDamageProbeScope
					case "wrong_operation":
						g.OperationID = cmd.Resume().Identity.OperationID
					case "expired_grant":
						g.IssuedAt, g.ExpiresAt = now.Add(-time.Minute), now.Add(-time.Second)
					}
					json.NewEncoder(w).Encode(map[string]any{"grant": executiongrant.Grant{Payload: g}})
				case "/v1/nodes/checkpoints/damage-fence-complete":
					var in hostruntime.CheckpointDamageFenceResult
					if json.NewDecoder(r.Body).Decode(&in) != nil || !in.ValidFor(cmd) {
						t.Error("invalid receipt posted")
					}
					done := op
					if scenario == "changed_ack" {
						in.CompletedAt = in.CompletedAt.Add(time.Nanosecond)
					}
					done.Result = &in
					json.NewEncoder(w).Encode(map[string]any{"fence": done, "replay": false})
				default:
					t.Error("unexpected request", r.URL.Path)
					http.Error(w, "denied", 403)
				}
			}))
			client := open()
			defer client.Close()
			client.cfg.HelperSocket = "/fake/helper.sock"
			// rv995: the resume the fence cancels left a result-less journal
			// entry when it was attempted.
			attempted := checkpointState{Version: 1, Phase: "resume", CheckpointID: op.CheckpointID, SHA256: command.CheckpointResume.SHA256(), Resume: &command, Intent: true}
			if command.CheckpointResume.SHA256() != cmd.Resume().SHA256() {
				t.Fatal("fixture resume")
			}
			if e := client.saveCheckpoint(attempted); e != nil {
				t.Fatal(e)
			}
			fenced, looked := 0, 0
			if scenario != "no_helper" {
				client.SetCheckpointRuntime(CheckpointRuntime{
					DamageFence: func(_ context.Context, socket string, c hostruntime.CheckpointDamageFenceCommand, g executiongrant.Grant) (hostruntime.CheckpointDamageFenceResult, error) {
						fenced++
						if socket != "/fake/helper.sock" || g.Payload.Scope != executiongrant.CheckpointDamageFenceScope || c.SHA256() != cmd.SHA256() {
							t.Error("helper call binding")
						}
						switch scenario {
						case "lost_response", "lost_response_not_found":
							return hostruntime.CheckpointDamageFenceResult{}, errors.New("lost")
						case "invalid_receipt":
							bad := result
							bad.CommandSHA256 = strings.Repeat("0", 64)
							return bad, nil
						}
						return result, nil
					},
					DamageFenceLookup: func(_ context.Context, _ string, c hostruntime.CheckpointDamageFenceCommand) (hostruntime.CheckpointDamageFenceResult, bool, error) {
						looked++
						if scenario == "lost_response_not_found" {
							return hostruntime.CheckpointDamageFenceResult{}, false, nil
						}
						return result, true, nil
					},
				})
			}
			err := client.reconcileCheckpointDamageFence(context.Background())
			completed := requests["/v1/nodes/checkpoints/damage-fence-complete"]
			records, e := client.readCheckpoints()
			if e != nil {
				t.Fatal(e)
			}
			_, kept := records[attempted.key()]
			// Only a valid helper fence receipt (direct or by the one lookup)
			// frees the fenced resume's journal slot, before the completion.
			if proven := scenario == "fenced" || scenario == "lost_response" || scenario == "changed_ack"; kept == proven {
				t.Fatal("fenced resume journal entry kept", kept, "with a proven fence", proven)
			}
			switch scenario {
			case "fenced":
				if err != nil || fenced != 1 || looked != 0 || completed != 1 {
					t.Fatal("fence flow", err, fenced, looked, completed)
				}
			case "lost_response":
				if err != nil || fenced != 1 || looked != 1 || completed != 1 {
					t.Fatal("one lookup adopts the durable fence", err, fenced, looked, completed)
				}
			case "idle", "cp_unsupported":
				if err != nil || fenced != 0 || requests["/v1/nodes/checkpoints/damage-fence-authorize"] != 0 {
					t.Fatal("no fence to deliver", err, fenced)
				}
			case "no_helper":
				if err != nil || len(requests) != 0 {
					t.Fatal("a node without the helper fence asked the CP", err, requests)
				}
			case "wrong_scope", "wrong_operation", "expired_grant", "foreign_node", "delivered_result":
				if err == nil || fenced != 0 || completed != 0 {
					t.Fatal("an unbound fence reached the helper", err, fenced, completed)
				}
			case "lost_response_not_found", "invalid_receipt":
				if err == nil || completed != 0 {
					t.Fatal("an unproven fence was completed", err, completed)
				}
			case "changed_ack":
				if err == nil || completed != 1 {
					t.Fatal("a changed acknowledgment was accepted", err)
				}
			}
		})
	}
}

// The heartbeat advertises checkpoint_damage_fence exactly when the helper
// fence, its lookup and a helper socket are installed, beside the CKP-105
// capabilities.
func TestHeartbeatAdvertisesDamageFence(t *testing.T) {
	cp := newRevocationCP(t)
	var reports []map[string]json.RawMessage
	cp.set(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Sequence     int64                      `json:"sequence"`
			Capabilities map[string]json.RawMessage `json:"capabilities"`
		}
		json.NewDecoder(r.Body).Decode(&in)
		reports = append(reports, in.Capabilities)
		json.NewEncoder(w).Encode(map[string]any{"id": revokedTestNode, "state": "Validating", "sequence": in.Sequence})
	})
	c := cp.enrolled(t)
	fence := func(context.Context, string, hostruntime.CheckpointDamageFenceCommand, executiongrant.Grant) (hostruntime.CheckpointDamageFenceResult, error) {
		return hostruntime.CheckpointDamageFenceResult{}, errors.New("unused")
	}
	lookup := func(context.Context, string, hostruntime.CheckpointDamageFenceCommand) (hostruntime.CheckpointDamageFenceResult, bool, error) {
		return hostruntime.CheckpointDamageFenceResult{}, false, nil
	}
	steps := []struct {
		name string
		set  func()
		want bool
	}{
		{"no runtime, no socket", func() {}, false},
		{"runtime without a socket", func() { c.SetCheckpointRuntime(CheckpointRuntime{DamageFence: fence, DamageFenceLookup: lookup}) }, false},
		{"socket without the lookup", func() {
			c.cfg.HelperSocket = filepath.Join(t.TempDir(), "absent.sock")
			c.SetCheckpointRuntime(CheckpointRuntime{DamageFence: fence})
		}, false},
		{"fence, lookup and socket", func() { c.SetCheckpointRuntime(CheckpointRuntime{DamageFence: fence, DamageFenceLookup: lookup}) }, true},
	}
	for i, step := range steps {
		step.set()
		if e := c.Heartbeat(context.Background()); e != nil {
			t.Fatal(e)
		}
		if _, present := reports[i][machines.CheckpointDamageRecoveryCapability]; present {
			t.Fatal("premature recovery advertisement", step.name)
		}
		v, ok := reports[i][machines.CheckpointDamageFenceCapability]
		if ok != step.want || ok && string(v) != "1" {
			t.Fatalf("%s: advertised %v %s", step.name, ok, v)
		}
	}
}

func damageStopFixture(t *testing.T) hostruntime.CheckpointDamageRecoveryResult {
	t.Helper()
	_, prev := checkpointLifecycleFixture(t)
	_, f := transitiontest.DamageFence(prev.Command, strings.Repeat("d", 32), strings.Repeat("f4", 16))
	m := prev.Command.Manifest
	id := checkpoint.ResumeIdentity{OperationID: strings.Repeat("ab", 16), AssignmentID: strings.Repeat("cd", 16), AssignmentEpoch: 1, MachineGeneration: prev.Command.Identity.MachineGeneration + 1, NodeGenerationSHA256: prev.Command.Identity.NodeGenerationSHA256}
	c := hostruntime.CheckpointDamageRecoveryCommand{Version: 1, MachineCommandSHA256: strings.Repeat("9", 64), Candidate: hostruntime.CheckpointDamageCandidate{Version: 1, Fence: f, FenceSHA256: f.SHA256(), Source: checkpoint.DamageSourceOwnerDisks, Identity: id, IssuedAt: f.CompletedAt, ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}}
	v := prev.Status
	v.OperationID, v.CommandSHA256 = id.OperationID, c.SHA256()
	v.GuestBootID = "41234567-89ab-cdef-0123-456789abcdee"
	v.Evidence.GuestBootID = v.GuestBootID
	v.Evidence.RuntimeUID = 65538
	v.Evidence.CheckpointNetwork = nil
	runtime := prev.Runtime
	runtime.OperationID, runtime.CommandSHA256 = v.OperationID, v.CommandSHA256
	r := hostruntime.CheckpointDamageRecoveryResult{Version: 1, Command: c, Status: v, Runtime: runtime, CurrentCompatibility: m.Compatibility, CompletedAt: v.StartedAt.Add(time.Second), ProcessStateLost: true}
	return r
}
func TestDamageStopJournal(t *testing.T) {
	r := damageStopFixture(t)
	c, v := r.Command, r.Status
	id, m := c.Candidate.Identity, c.Candidate.Fence.Command.Resume().Manifest
	stop := strings.Repeat("de", 16)
	s := stopState{Version: 2, RecoveryResultSHA256: r.SHA256(), OperationID: v.OperationID, CommandSHA256: v.CommandSHA256, StopOperationID: stop}
	if !validDamageStopState(s, r, stop) || validDamageStopState(s, r, id.AssignmentID) {
		t.Fatal("intent")
	}
	bad := s
	bad.CommandSHA256 = c.MachineCommandSHA256
	if validDamageStopState(bad, r, stop) {
		t.Fatal("machine preimage")
	}
	end := r.CompletedAt.Add(time.Second)
	v.State, v.StoppedAt, v.Evidence.CleanupVerified = "stopped", &end, true
	v.Shutdown = damageStopShutdown(v, stop)
	s.Status = &v
	if !validDamageStopState(s, r, stop) {
		t.Fatal("status")
	}
	end = r.CompletedAt.Add(-time.Millisecond)
	if !v.ValidObservation() || validDamageStopState(s, r, stop) {
		t.Fatal("early stop")
	}
	end = r.CompletedAt.Add(time.Second)
	v.Evidence.RuntimeUID++
	if validDamageStopState(s, r, stop) {
		t.Fatal("changed uid")
	}
	v.Evidence.RuntimeUID--
	d := machines.StopCompletion{MachineID: m.Source.MachineID, NodeID: m.Source.NodeID, OperationID: stop, CreateOperationID: v.OperationID, CommandSHA256: v.CommandSHA256, ObservedState: "stopped", ComputeReleased: true, ReservationsHeld: true, CompletedAt: end}
	s.Completion = &d
	if !validDamageStopState(s, r, stop) {
		t.Fatal("receipt")
	}
	open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) { t.Error("unexpected stop request") }))
	client := open()
	if err := client.saveStop(s); err != nil {
		t.Fatal(err)
	}
	client.Close()
	client = open()
	defer client.Close()
	if got, ok, err := client.readDamageStop(r, id.AssignmentID); err == nil || ok || got.Status != nil {
		t.Fatal("unbound journal", err)
	}
	if got, ok, err := client.readDamageStop(r, stop); err != nil || !ok || got.Completion == nil || !got.Completion.ComputeReleased {
		t.Fatal("reopen", err)
	}
	func() {
		saved := journalSyncHook
		defer func() { journalSyncHook = saved }()
		fault := errors.New("stop directory sync")
		journalSyncHook = func(f *os.File) error {
			info, err := f.Stat()
			if err == nil && info.IsDir() {
				return fault
			}
			return err
		}
		if got, ok, err := client.readDamageStop(r, stop); !errors.Is(err, fault) || ok || got != (stopState{}) {
			t.Fatal("unconfirmed stop", err)
		}
	}()
	foreign := id.AssignmentID
	client.nodeIdentity.Store(&foreign)
	if got, ok, err := client.readDamageStop(r, stop); err == nil || ok || got != (stopState{}) {
		t.Fatal("foreign owner", err)
	}
	d.ReservationsHeld = false
	if validDamageStopState(s, r, stop) {
		t.Fatal("lost disk hold")
	}
	d.ReservationsHeld = true
	s.Status = nil
	if validDamageStopState(s, r, stop) {
		t.Fatal("missing status")
	}
}
