package nodeclient

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
)

// ckp100ColdNodeFixture is a cold recovery assignment over one prelaunch
// abort, with a builder for its receipt.
func ckp100ColdNodeFixture(t *testing.T) (machines.Command, hostruntime.CheckpointColdRecoveryCommand, func(time.Time) hostruntime.CheckpointColdRecoveryResult) {
	t.Helper()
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
		t.Fatal("cold command fixture")
	}
	build := func(at time.Time) hostruntime.CheckpointColdRecoveryResult {
		r := hostruntime.CheckpointColdRecoveryResult{Version: 1, Command: q, Status: resumed.Status, Runtime: resumed.Runtime, CurrentCompatibility: q.Abort.Command.Resume.Manifest.Compatibility, CompletedAt: at, ProcessStateLost: true}
		r.Status.OperationID = command.OperationID
		r.Status.CommandSHA256 = command.SHA256()
		r.Status.StartedAt = q.IssuedAt
		r.Status.GuestBootID = "01234567-89ab-cdef-0123-456789abcdee"
		r.Status.Evidence.GuestBootID = r.Status.GuestBootID
		r.Runtime.OperationID = command.OperationID
		r.Runtime.CommandSHA256 = command.SHA256()
		return r
	}
	if !build(q.IssuedAt).ValidFor(q) {
		t.Fatal("cold receipt fixture")
	}
	return command, q, build
}

func ckp100CommandSHA(body []byte) string {
	var in map[string]string
	_ = json.Unmarshal(body, &in)
	return in["command_sha256"]
}

func ckp100JSONSHA(v any) string {
	raw, _ := json.Marshal(v)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// ckp100Foreign returns r for a different command of the same family: a
// receipt the helper could hold, but not the receipt of the command sent.
func ckp100Foreign[R any](r R, shift func(*R)) R {
	shift(&r)
	return r
}

// CKP-100: the cold and prelaunch-abort families settle a refused, late or
// lost execute response by exactly one lookup in the same delivery, adopt
// only the receipt of the command they sent, and never execute twice in one
// delivery.
func TestColdAndAbortFamiliesSettleLostResponseByOneLookup(t *testing.T) {
	command, q, coldResult := ckp100ColdNodeFixture(t)
	checkpointID := q.Abort.Command.Resume.Manifest.CheckpointID
	node, generation := command.NodeID, command.NodeGeneration
	notCold := func(context.Context, string, hostruntime.CheckpointColdRecoveryCommand) (hostruntime.CheckpointColdRecoveryResult, bool, error) {
		return hostruntime.CheckpointColdRecoveryResult{}, false, nil
	}
	coldAck := func(o machines.CheckpointColdOperation) any {
		o.OperationID, o.CheckpointID, o.Command = command.OperationID, checkpointID, command
		return map[string]any{"replayed": false, "cold_recovery": o}
	}
	{
		type R = hostruntime.CheckpointColdRecoveryResult
		s0 := checkpointState{Version: 1, Phase: "cold", CheckpointID: checkpointID, SHA256: command.SHA256(), Cold: &command}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "cold_recovery", state: func(*testing.T) checkpointState { return s0 }, prefix: "cold",
			node: node, generation: generation, operation: command.OperationID,
			executionHash: ckp100CommandSHA, scope: executiongrant.CheckpointColdRecoveryScope,
			ack: func(b []byte) any {
				got := ckp100Decode[R](b)
				return coldAck(machines.CheckpointColdOperation{Receipt: &got})
			},
			extra: func(path string) (any, bool) {
				// The cold launch reserves its lifecycle receipt before and
				// after the helper call.
				return machines.CommandReceipt{OperationID: command.OperationID, AssignmentID: command.AssignmentID, NodeID: command.NodeID, CommandSHA256: command.SHA256(), Scope: "assignment_received", ReceivedAt: time.Now().UTC()}, path == "/v1/nodes/commands/ack"
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					ColdLookup: func(context.Context, string, hostruntime.CheckpointColdRecoveryCommand) (R, bool, error) {
						return n.lookup()
					},
					Cold: func(_ context.Context, _ string, c hostruntime.CheckpointColdRecoveryCommand, _ executiongrant.Grant) (R, error) {
						return n.execute(coldResult, func() R {
							return ckp100Foreign(coldResult(time.Now().UTC()), func(r *R) { r.Command.IssuedAt = r.Command.IssuedAt.Add(time.Millisecond) })
						})
					},
				}
			},
			flush:   func(c *Client, s checkpointState) error { return c.flushColdCheckpoint(context.Background(), s) },
			journal: func(s checkpointState) *R { return s.ColdResult },
			sha:     func(r R) string { return ckp100JSONSHA(r) },
		})
	}
	{
		type R = hostruntime.CheckpointColdDisposalResult
		d := hostruntime.CheckpointColdDisposalCommand{Version: 1, OperationID: strings.Repeat("a", 32), Cold: q, IssuedAt: q.IssuedAt.Add(time.Millisecond)}
		build := func(at time.Time) R {
			return R{Version: 1, Command: d, FenceSHA256: d.FenceSHA256(), ColdCommandSHA256: q.SHA256(), NoLaunchVerified: true, ArtifactsRemoved: true, CompletedAt: at}
		}
		s0 := checkpointState{Version: 1, Phase: "cold-disposal", CheckpointID: checkpointID, SHA256: d.SHA256(), Cold: &command, ColdDisposal: &d}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "cold_disposal", state: func(*testing.T) checkpointState { return s0 }, prefix: "cold-disposal",
			node: node, generation: generation, operation: d.OperationID,
			executionHash: ckp100CommandSHA, scope: executiongrant.CheckpointColdDisposalScope,
			ack: func(b []byte) any {
				got := ckp100Decode[R](b)
				return coldAck(machines.CheckpointColdOperation{DisposalCommand: &d, DisposalReceipt: &got})
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					ColdLookup: notCold,
					ColdDisposalLookup: func(context.Context, string, hostruntime.CheckpointColdDisposalCommand) (R, bool, error) {
						return n.lookup()
					},
					ColdDisposal: func(context.Context, string, hostruntime.CheckpointColdDisposalCommand, executiongrant.Grant) (R, error) {
						return n.execute(build, func() R {
							return ckp100Foreign(build(time.Now().UTC()), func(r *R) { r.Command.IssuedAt = r.Command.IssuedAt.Add(time.Millisecond) })
						})
					},
				}
			},
			flush: func(c *Client, s checkpointState) error {
				return c.flushColdDisposalCheckpoint(context.Background(), s)
			},
			journal: func(s checkpointState) *R { return s.ColdDisposalResult },
			sha:     func(r R) string { return ckp100JSONSHA(r) },
		})
	}
	{
		type R = hostruntime.CheckpointColdLaunchRecoveryResult
		d := hostruntime.CheckpointColdLaunchRecoveryCommand{Version: 1, OperationID: strings.Repeat("a", 32), Cold: q, IssuedAt: q.IssuedAt.Add(time.Millisecond), TargetDataLossAcknowledged: true}
		build := func(at time.Time) R {
			return R{Version: 1, Command: d, FenceSHA256: d.FenceSHA256(), ColdCommandSHA256: q.SHA256(), TargetProfileSHA256: strings.Repeat("9", 64), PreparedSHA256: strings.Repeat("8", 64), LaunchedSHA256: strings.Repeat("6", 64), HostBootID: q.Abort.Command.Resume.Manifest.Compatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 100, StartTicks: 1000}, Process: hostruntime.ProcessIdentity{PID: 101, StartTicks: 1001}, ExecutorsExited: true, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: at}
		}
		s0 := checkpointState{Version: 1, Phase: "cold-launch-recovery", CheckpointID: checkpointID, SHA256: d.SHA256(), Cold: &command, ColdLaunchRecovery: &d}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "cold_launch_recovery", state: func(*testing.T) checkpointState { return s0 }, prefix: "cold-launch-recovery",
			node: node, generation: generation, operation: d.OperationID,
			executionHash: ckp100CommandSHA, scope: executiongrant.CheckpointColdLaunchRecoveryScope,
			ack: func(b []byte) any {
				got := ckp100Decode[R](b)
				return coldAck(machines.CheckpointColdOperation{LaunchRecoveryCommand: &d, LaunchRecoveryReceipt: &got})
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					ColdLookup: notCold,
					ColdLaunchRecoveryLookup: func(context.Context, string, hostruntime.CheckpointColdLaunchRecoveryCommand) (R, bool, error) {
						return n.lookup()
					},
					ColdLaunchRecovery: func(context.Context, string, hostruntime.CheckpointColdLaunchRecoveryCommand, executiongrant.Grant) (R, error) {
						return n.execute(build, func() R {
							return ckp100Foreign(build(time.Now().UTC()), func(r *R) { r.Command.IssuedAt = r.Command.IssuedAt.Add(time.Millisecond) })
						})
					},
				}
			},
			flush: func(c *Client, s checkpointState) error {
				return c.flushColdLaunchRecoveryCheckpoint(context.Background(), s)
			},
			journal: func(s checkpointState) *R { return s.ColdLaunchRecoveryResult },
			sha:     func(r R) string { return ckp100JSONSHA(r) },
		})
	}
	{
		type R = hostruntime.CheckpointColdContainedRecoveryResult
		d := hostruntime.CheckpointColdContainedRecoveryCommand{TerminationAcknowledged: true, Version: 1, OperationID: strings.Repeat("a", 32), Cold: q, IssuedAt: q.IssuedAt.Add(time.Millisecond), TargetDataLossAcknowledged: true}
		build := func(at time.Time) R {
			return R{Version: 1, Command: d, FenceSHA256: d.FenceSHA256(), ColdCommandSHA256: q.SHA256(), TargetProfileSHA256: strings.Repeat("9", 64), PreparedSHA256: strings.Repeat("8", 64), ContainmentSHA256: strings.Repeat("6", 64), HostBootID: q.Abort.Command.Resume.Manifest.Compatibility.HostBootID, Helper: hostruntime.ProcessIdentity{PID: 100, StartTicks: 1000}, Cgroup: hostruntime.ObjectIdentity{Device: 1, Inode: 2}, KillRequestedAt: d.IssuedAt, DrainedAt: d.IssuedAt, KillIssued: true, HelperExited: true, ResourcesRemoved: true, ArtifactsRemoved: true, CompletedAt: at}
		}
		s0 := checkpointState{Version: 1, Phase: "cold-contained-recovery", CheckpointID: checkpointID, SHA256: d.SHA256(), Cold: &command, ColdContainedRecovery: &d}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "cold_contained_recovery", state: func(*testing.T) checkpointState { return s0 }, prefix: "cold-contained-recovery",
			node: node, generation: generation, operation: d.OperationID,
			executionHash: ckp100CommandSHA, scope: executiongrant.CheckpointColdContainedRecoveryScope,
			ack: func(b []byte) any {
				got := ckp100Decode[R](b)
				return coldAck(machines.CheckpointColdOperation{ContainedRecoveryCommand: &d, ContainedRecoveryReceipt: &got})
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					ColdLookup: notCold,
					ColdContainedRecoveryLookup: func(context.Context, string, hostruntime.CheckpointColdContainedRecoveryCommand) (R, bool, error) {
						return n.lookup()
					},
					ColdContainedRecovery: func(context.Context, string, hostruntime.CheckpointColdContainedRecoveryCommand, executiongrant.Grant) (R, error) {
						return n.execute(build, func() R {
							return ckp100Foreign(build(time.Now().UTC()), func(r *R) { r.Command.IssuedAt = r.Command.IssuedAt.Add(time.Millisecond) })
						})
					},
				}
			},
			flush: func(c *Client, s checkpointState) error {
				return c.flushColdContainedRecoveryCheckpoint(context.Background(), s)
			},
			journal: func(s checkpointState) *R { return s.ColdContainedRecoveryResult },
			sha:     func(r R) string { return ckp100JSONSHA(r) },
		})
	}
	{
		type R = hostruntime.CheckpointAbortResult
		resume, a, _ := nodeAbortFixture(t)
		build := func(at time.Time) R {
			return R{Version: 1, Command: a, FenceSHA256: a.FenceSHA256(), SourceExit: a.Refusal.SourceExit, OwnershipRevision: 1, CompletedAt: at}
		}
		s0, err := checkpointAssigned(machines.CheckpointOperation{ID: a.Resume.Manifest.CheckpointID, NodeID: resume.NodeID, State: "aborting", ResumeCommand: &resume, AbortCommand: &a})
		if err != nil {
			t.Fatal(err)
		}
		runCKP100Node(t, ckp100NodeFamily[R]{
			name: "prelaunch_abort", state: func(*testing.T) checkpointState { return s0 }, prefix: "abort",
			node: a.Resume.Manifest.Source.NodeID, generation: a.Resume.Identity.NodeGenerationSHA256, operation: a.OperationID,
			executionHash: ckp100CommandSHA, scope: executiongrant.CheckpointAbortScope,
			ack: func(b []byte) any {
				got := ckp100Decode[R](b)
				return map[string]any{"checkpoint": machines.CheckpointOperation{ID: a.Resume.Manifest.CheckpointID, NodeID: resume.NodeID, State: "aborted", AbortReceipt: &got}}
			},
			startLookups: 1,
			runtime: func(n *ckp100NodeRun[R]) CheckpointRuntime {
				return CheckpointRuntime{
					AbortLookup: func(context.Context, string, hostruntime.CheckpointAbortCommand) (R, bool, error) { return n.lookup() },
					ResumeLookup: func(context.Context, string, machines.Command) (hostruntime.ResumeResult, bool, error) {
						return hostruntime.ResumeResult{}, false, nil
					},
					Abort: func(context.Context, string, hostruntime.CheckpointAbortCommand, executiongrant.Grant) (R, error) {
						return n.execute(build, func() R {
							return ckp100Foreign(build(time.Now().UTC()), func(r *R) { r.Command.IssuedAt = r.Command.IssuedAt.Add(time.Millisecond) })
						})
					},
				}
			},
			flush:   func(c *Client, s checkpointState) error { return c.flushCheckpoint(context.Background(), s) },
			journal: func(s checkpointState) *R { return s.AbortResult },
			sha:     func(r R) string { return ckp100JSONSHA(r) },
		})
	}
}
