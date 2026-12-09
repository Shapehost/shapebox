package nodeclient

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCheckpointColdContainedRecoveryLostReplyAndWinner(t *testing.T) {
	for _, mode := range []string{"recovery", "completed", "prior_disposal"} {
		t.Run(mode, func(t *testing.T) {
			winner := mode != "recovery"
			old, _, abort := nodeAbortFixture(t)
			_, resumed := checkpointLifecycleFixture(t)
			command := old
			command.Version = 6
			command.Action = "machine.checkpoint.cold-recover"
			command.CheckpointResume = nil
			command.OperationID = strings.Repeat("7", 32)
			command.AssignmentID = strings.Repeat("8", 32)
			command.Generation++
			command.PreviousOperationID = old.OperationID
			command.PreviousCommandSHA256 = old.SHA256()
			command.DiskOwnerOperationID = command.OperationID
			q := hostruntime.CheckpointColdRecoveryCommand{Version: 1, Abort: abort, Identity: checkpoint.ResumeIdentity{OperationID: command.OperationID, AssignmentID: command.AssignmentID, AssignmentEpoch: 1, MachineGeneration: command.Generation, NodeGenerationSHA256: command.NodeGeneration}, IssuedAt: time.Now().UTC(), ProcessLossAcknowledged: true, DiskConsistency: hostruntime.CheckpointColdDiskConsistency}
			command.CheckpointColdRecovery = &q
			q.MachineCommandSHA256 = command.MachineCommandPreimageSHA256()
			if !command.Valid() {
				t.Fatal("command")
			}
			for _, mutate := range []func(*machines.Command){func(c *machines.Command) { c.Template.Name = "changed" }, func(c *machines.Command) { c.ReservedDiskMiB++ }, func(c *machines.Command) { c.NodeGeneration = strings.Repeat("f", 64) }, func(c *machines.Command) { c.PreviousOperationID = strings.Repeat("9", 32) }} {
				changed := command
				mutate(&changed)
				if changed.Valid() || changed.SHA256() != "" {
					t.Fatal("outer authority changed without rebinding")
				}
			}
			for version := 1; version <= 5; version++ {
				changed := command
				changed.Version = version
				if changed.Valid() {
					t.Fatal("cold payload accepted in legacy version", version)
				}
			}

			result := hostruntime.CheckpointColdRecoveryResult{Version: 1, Command: q, Status: resumed.Status, Runtime: resumed.Runtime, CurrentCompatibility: q.Abort.Command.Resume.Manifest.Compatibility, CompletedAt: q.IssuedAt, ProcessStateLost: true}
			result.Status.OperationID = command.OperationID
			result.Status.CommandSHA256 = command.SHA256()
			result.Status.StartedAt = q.IssuedAt
			result.Status.GuestBootID = "01234567-89ab-cdef-0123-456789abcdee"
			result.Status.Evidence.GuestBootID = result.Status.GuestBootID
			result.Runtime.OperationID = command.OperationID
			result.Runtime.CommandSHA256 = command.SHA256()
			if !result.ValidFor(q) {
				t.Fatal("result")
			}

			disposal := hostruntime.CheckpointColdContainedRecoveryCommand{Version: 1, OperationID: strings.Repeat("a", 32), Cold: q, IssuedAt: q.IssuedAt.Add(time.Millisecond), TargetDataLossAcknowledged: true, TerminationAcknowledged: true}
			proof := hostruntime.CheckpointColdContainedRecoveryResult{Version: 1, Command: disposal, FenceSHA256: disposal.FenceSHA256(), ColdCommandSHA256: q.SHA256(), TargetProfileSHA256: strings.Repeat("9", 64), PreparedSHA256: strings.Repeat("8", 64), ContainmentSHA256: strings.Repeat("6", 64), HostBootID: q.Abort.Command.Resume.Manifest.Compatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 100, StartTicks: 1000}, Cgroup: hostruntime.ObjectIdentity{Device: 1, Inode: 2}, HelperExited: true, KillIssued: true, KillRequestedAt: disposal.IssuedAt, DrainedAt: disposal.IssuedAt, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: disposal.IssuedAt}
			prior := hostruntime.CheckpointColdDisposalCommand{Version: 1, OperationID: strings.Repeat("b", 32), Cold: q, IssuedAt: q.IssuedAt}
			priorResult := hostruntime.CheckpointColdDisposalResult{Version: 1, Command: prior, FenceSHA256: prior.FenceSHA256(), ColdCommandSHA256: q.SHA256(), NoLaunchVerified: true, ArtifactsRemoved: true, CompletedAt: prior.IssuedAt}
			calls, lookups := 0, 0
			open, _ := commandClientFixture(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/v1/nodes/checkpoints/cold-contained-recovery-complete":
					calls++
					if calls == 1 {
						http.Error(w, "lost", 503)
						return
					}
					json.NewEncoder(w).Encode(map[string]any{"replayed": true, "cold_recovery": machines.CheckpointColdOperation{OperationID: command.OperationID, CheckpointID: q.Abort.Command.Resume.Manifest.CheckpointID, Command: command, ContainedRecoveryCommand: &disposal, ContainedRecoveryReceipt: &proof}})
				case "/v1/nodes/checkpoints/cold-disposal-complete":
					json.NewEncoder(w).Encode(map[string]any{"replayed": true, "cold_recovery": machines.CheckpointColdOperation{OperationID: command.OperationID, CheckpointID: q.Abort.Command.Resume.Manifest.CheckpointID, Command: command, DisposalCommand: &prior, DisposalReceipt: &priorResult}})
				case "/v1/nodes/checkpoints/cold-complete":
					json.NewEncoder(w).Encode(map[string]any{"replayed": true, "cold_recovery": machines.CheckpointColdOperation{OperationID: command.OperationID, CheckpointID: q.Abort.Command.Resume.Manifest.CheckpointID, Command: command, Receipt: &result}})
				case "/v1/nodes/commands/ack":
					json.NewEncoder(w).Encode(machines.CommandReceipt{OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), Scope: "assignment_received", ReceivedAt: time.Now().UTC()})
				default:
					t.Error("unexpected request", r.URL.Path)
					http.Error(w, "unexpected", 403)
				}
			}))
			c := open()
			c.cfg.HelperSocket = "/fixture"
			runtime := CheckpointRuntime{ColdDisposalLookup: func(context.Context, string, hostruntime.CheckpointColdDisposalCommand) (hostruntime.CheckpointColdDisposalResult, bool, error) {
				return priorResult, true, nil
			}, ColdDisposal: func(context.Context, string, hostruntime.CheckpointColdDisposalCommand, executiongrant.Grant) (hostruntime.CheckpointColdDisposalResult, error) {
				t.Fatal("prior disposal repeated")
				return priorResult, nil
			}, ColdContainedRecoveryLookup: func(context.Context, string, hostruntime.CheckpointColdContainedRecoveryCommand) (hostruntime.CheckpointColdContainedRecoveryResult, bool, error) {
				lookups++
				return proof, !winner, nil
			}, ColdContainedRecovery: func(context.Context, string, hostruntime.CheckpointColdContainedRecoveryCommand, executiongrant.Grant) (hostruntime.CheckpointColdContainedRecoveryResult, error) {
				t.Fatal("duplicate disposal")
				return proof, nil
			}, ColdLookup: func(context.Context, string, hostruntime.CheckpointColdRecoveryCommand) (hostruntime.CheckpointColdRecoveryResult, bool, error) {
				if mode != "completed" {
					t.Fatal("lookup after durable terminal proof")
				}
				return result, true, nil
			}, Cold: func(context.Context, string, hostruntime.CheckpointColdRecoveryCommand, executiongrant.Grant) (hostruntime.CheckpointColdRecoveryResult, error) {
				t.Fatal("relaunch")
				return result, nil
			}}
			c.SetCheckpointRuntime(runtime)
			state := checkpointState{Version: 1, Phase: "cold-contained-recovery", CheckpointID: q.Abort.Command.Resume.Manifest.CheckpointID, SHA256: disposal.SHA256(), Cold: &command, ColdContainedRecovery: &disposal}
			if mode == "prior_disposal" {
				state.PriorDisposal = &prior
			}
			if e := c.saveCheckpoint(state); e != nil {
				t.Fatal(e)
			}
			oldstate := checkpointState{Version: 1, Phase: "cold", CheckpointID: state.CheckpointID, SHA256: command.SHA256(), Cold: &command, Intent: true}
			if e := c.saveCheckpoint(oldstate); e != nil {
				t.Fatal(e)
			}
			e := c.flushCheckpoint(context.Background(), state)
			if winner {
				defer c.Close()
				if e != nil {
					t.Fatal(e)
				}
				records, e := c.readCheckpoints()
				if e != nil {
					t.Fatal(e)
				}
				if _, ok := records[state.key()]; ok {
					t.Fatal("obsolete disposal retained")
				}
				return
			}
			if e == nil {
				t.Fatal("lost reply hidden")
			}
			c.Close()
			c = open()
			defer c.Close()
			c.cfg.HelperSocket = "/fixture"
			c.SetCheckpointRuntime(runtime)
			records, e := c.readCheckpoints()
			if e != nil {
				t.Fatal(e)
			}
			if e = c.flushCheckpoint(context.Background(), records[state.key()]); e != nil {
				t.Fatal(e)
			}
			records, e = c.readCheckpoints()
			if e != nil {
				t.Fatal(e)
			}
			if _, ok := records[oldstate.key()]; ok {
				t.Fatal("obsolete launch retained")
			}
			if lookups != 1 || calls != 2 {
				t.Fatal("repeated mutation", lookups, calls)
			}
			_, _, e = c.readCommandInbox(filepath.Join(c.cfg.StateDirectory, "command-inbox"))
			if e != nil {
				t.Fatal(e)
			}
		})
	}
}
