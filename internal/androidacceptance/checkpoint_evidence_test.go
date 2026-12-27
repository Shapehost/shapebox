package androidacceptance

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

const fixtureProject = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// Model the typed runtime receipt chain, with the resumed consumer of the
// previous checkpoint as the source of the next one.
func (a fakeAPI) suspend(f *fakeMachine) *machines.CheckpointOperation {
	m := f.m
	now, h := a.w.now.UTC(), hexN(1, 64)
	shape := runtimeprofile.Legacy()
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: "lab", HostBootID: "01234567-89ab-cdef-0123-456789abcdee", HostKernel: "6.8", CPUFingerprintSHA256: h, MicrocodeFingerprintSHA256: h, FirecrackerVersion: "1.16.0", JailerVersion: "1.16.0", DeviceLayoutSHA256: h}
	runtime := checkpoint.RuntimeIdentity{OperationID: m.CurrentOperationID, CommandSHA256: h, HostBootID: compat.HostBootID, PID: 100, StartTicks: 1, CgroupDevice: 1, CgroupInode: 1}
	if previous := a.w.cps[f.snapshot]; previous != nil {
		runtime = previous.ResumeReceipt.Runtime
	}
	source := checkpoint.Source{
		ProjectID: m.ProjectID, MachineID: m.ID, Generation: m.Generation, AssignmentID: m.AssignmentID, AssignmentEpoch: m.AssignmentEpoch, NodeID: m.NodeID, NodeGenerationSHA256: m.NodeGenerationSHA256,
		StartOperationID: m.CurrentOperationID, StartCommandSHA256: runtime.CommandSHA256, SuspendOperationID: a.w.id(), DiskOwnerOperationID: m.OperationID,
		ArtifactPolicyID: "policy", NetworkMode: "isolated_no_nic", ProfileSHA256: h, RuntimeProfileSHA256: shape.SHA256(), KernelSHA256: h, RootFSSHA256: h, DataDiskSHA256: h, FirecrackerSHA256: h, JailerSHA256: h, GuestBootID: f.binding().GuestBootID,
	}
	cmd := hostruntime.SuspendCommand{Version: 1, CheckpointID: a.w.id(), Source: source, Compatibility: compat, Resources: shape, IssuedAt: now}
	block := checkpoint.Artifact{Bytes: 4096, SHA256: h}
	if a.w.on("reverse_checkpoint_ids") && len(a.w.cps) == 0 {
		cmd.CheckpointID = strings.Repeat("f", 32)
	}
	manifest := checkpoint.Manifest{Version: 1, Kind: "execution", Durability: "local-only", SnapshotType: "full", CheckpointID: cmd.CheckpointID, Source: cmd.ManifestSource(), Compatibility: compat, Resources: shape, CreatedAt: now,
		Artifacts: checkpoint.Artifacts{Root: block, Data: block, Memory: checkpoint.Artifact{Bytes: shape.MemoryMiB << 20, SHA256: h}, State: block}}
	result := hostruntime.SuspendResult{Version: 1, Command: cmd, Manifest: manifest, SourceExit: checkpoint.ExitProof{Runtime: runtime, ReceiptSHA256: h, ExitedAt: now}, CompletedAt: now}
	discovery := hostruntime.CheckpointDiscovery{Version: 1, CheckpointID: cmd.CheckpointID, Source: source, Resources: shape, ChallengeID: a.w.id(), IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
	return &machines.CheckpointOperation{ID: cmd.CheckpointID, ProjectID: m.ProjectID, MachineID: m.ID, NodeID: m.NodeID, State: "suspended", Discovery: discovery, SuspendCommand: &cmd, SuspendReceipt: &result}
}

func (a fakeAPI) resume(f *fakeMachine, c *machines.CheckpointOperation) {
	now := a.w.now.UTC()
	manifest := c.SuspendReceipt.Manifest
	shape, s := manifest.Resources, manifest.Source
	f.m.Generation++
	f.m.AssignmentID = a.w.id()
	id := checkpoint.ResumeIdentity{OperationID: f.m.CurrentOperationID, MachineGeneration: f.m.Generation, AssignmentID: f.m.AssignmentID, AssignmentEpoch: 1, NodeGenerationSHA256: s.NodeGenerationSHA256}
	cmd := hostruntime.ResumeCommand{Version: 1, ProfileSHA256: s.ProfileSHA256, Manifest: manifest, ManifestSHA256: manifest.SHA256(), Identity: id, CurrentCompatibility: manifest.Compatibility, IssuedAt: now}
	artifacts, _ := json.Marshal(hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: hexN(1, 64), Kernel: s.KernelSHA256, RootFS: s.RootFSSHA256, DataDisk: s.DataDiskSHA256, Firecracker: s.FirecrackerSHA256, Jailer: s.JailerSHA256})
	c.ResumeCommand = &machines.Command{
		Version: 5, Action: "machine.resume", Generation: f.m.Generation, AssignmentID: f.m.AssignmentID, OperationID: id.OperationID, MachineID: c.MachineID, NodeID: c.NodeID, CheckpointResume: &cmd,
		Epoch: id.AssignmentEpoch, NodeGeneration: id.NodeGenerationSHA256, PreviousOperationID: s.StartOperationID, PreviousCommandSHA256: s.StartCommandSHA256, DiskOwnerOperationID: s.DiskOwnerOperationID,
		Artifacts: artifacts, Template: machines.TemplateSpec{Name: "test", Pool: "test", ArtifactPolicyID: s.ArtifactPolicyID, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryMiB, OverheadMiB: shape.OverheadMiB, DiskMiB: shape.DiskMiB, SnapshotMiB: shape.SnapshotMiB},
		ReservedVCPUs: shape.VCPUs, ReservedMemoryMiB: shape.MemoryMiB + shape.OverheadMiB, ReservedDiskMiB: shape.DiskMiB + shape.SnapshotMiB,
	}
	cmd.MachineCommandSHA256 = c.ResumeCommand.MachineCommandPreimageSHA256()
	runtime := c.SuspendReceipt.SourceExit.Runtime
	runtime.OperationID, runtime.CommandSHA256 = id.OperationID, cmd.SHA256()
	runtime.PID++
	status := hostruntime.PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", State: "running", OperationID: id.OperationID, StartedAt: now, GuestBootID: s.GuestBootID, CommandSHA256: runtime.CommandSHA256, NetworkMode: s.NetworkMode, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), ProfileSHA256: s.ProfileSHA256,
		Evidence: hostruntime.Evidence{GuestBootID: s.GuestBootID, GuestReady: true, BlockProbeVerified: true, VMState: "Running", RuntimeUID: 1000, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true,
			CgroupLimits: map[string]string{"memory.max": fmt.Sprint((shape.MemoryMiB + shape.OverheadMiB) << 20), "cpu.max": fmt.Sprintf("%d 100000", shape.VCPUs*100000), "pids.max": fmt.Sprint(shape.PidsMax)}}}
	c.ResumeReceipt = &hostruntime.ResumeResult{Version: 1, Command: cmd, Status: status, Runtime: runtime, CompletedAt: now}
}

func (a fakeAPI) collect(c *machines.CheckpointOperation) {
	now := a.w.now.UTC()
	next := a.w.cps[a.w.machines[c.MachineID].snapshot]
	s := c.SuspendReceipt.Manifest.Source
	cmd := hostruntime.CheckpointCollectCommand{Version: 1, OperationID: a.w.id(), NodeGenerationSHA256: s.NodeGenerationSHA256, MachineID: c.MachineID, NodeID: c.NodeID, DiskOwnerOperationID: s.DiskOwnerOperationID, ProfileSHA256: s.ProfileSHA256, Target: *c.SuspendReceipt, Resume: *c.ResumeReceipt, Successor: *next.SuspendReceipt}
	id := cmd.Resume.Command.ResumeIdentity()
	owner := checkpoint.Ownership{Version: 1, CheckpointID: c.ID, ManifestSHA256: cmd.Target.Manifest.SHA256(), Revision: 5, Phase: "retired", SourceExit: &cmd.Target.SourceExit, Resume: &id, Runtime: &cmd.Resume.Runtime, ResumeExit: &cmd.Successor.SourceExit}
	collection := checkpoint.CollectionReceipt{Version: 1, Manifest: cmd.Target.Manifest, Ownership: owner, CollectedAt: now}
	c.CollectCommand = &cmd
	c.CollectReceipt = &hostruntime.CheckpointCollectResult{Version: 1, Command: cmd, Collection: collection, CompletedAt: now, ArtifactsRemoved: true, BackingRemoved: !a.w.hit("collect_backing_kept")}
}

func (a fakeAPI) cleanup(c *machines.CheckpointOperation) {
	now := a.w.now.UTC()
	s := c.SuspendReceipt.Manifest.Source
	cmd := hostruntime.CheckpointCleanupCommand{Version: 1, OperationID: a.w.id(), MachineID: c.MachineID, NodeID: c.NodeID, StartOperationID: s.StartOperationID, StartCommandSHA256: s.StartCommandSHA256, DiskOwnerOperationID: s.DiskOwnerOperationID, NodeGenerationSHA256: s.NodeGenerationSHA256, ProfileSHA256: s.ProfileSHA256, Checkpoints: []hostruntime.CheckpointPin{{CheckpointID: c.ID, ManifestSHA256: c.SuspendReceipt.Manifest.SHA256()}}}
	for _, prior := range a.w.cps {
		if prior.MachineID == c.MachineID && prior.ID != c.ID && prior.SuspendReceipt != nil && prior.SuspendReceipt.Manifest.CheckpointID == prior.ID {
			cmd.Checkpoints = append(cmd.Checkpoints, hostruntime.CheckpointPin{CheckpointID: prior.ID, ManifestSHA256: prior.SuspendReceipt.Manifest.SHA256()})
		}
	}
	if a.w.on("cleanup_omit_previous") {
		cmd.Checkpoints = cmd.Checkpoints[:1]
	}
	if a.w.on("cleanup_change_previous") && len(cmd.Checkpoints) > 1 {
		cmd.Checkpoints[1].ManifestSHA256 = hexN(777, 64)
	}
	if a.w.on("cleanup_extra") {
		cmd.Checkpoints = append(cmd.Checkpoints, hostruntime.CheckpointPin{CheckpointID: a.w.id(), ManifestSHA256: hexN(778, 64)})
	}
	slices.SortFunc(cmd.Checkpoints, func(a, b hostruntime.CheckpointPin) int { return strings.Compare(a.CheckpointID, b.CheckpointID) })
	if c.ResumeReceipt != nil {
		cmd.StartOperationID = c.ResumeReceipt.Runtime.OperationID
		cmd.StartCommandSHA256 = c.ResumeReceipt.Runtime.CommandSHA256
	}
	deleted := hostruntime.DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: cmd.StartOperationID, CommandSHA256: cmd.StartCommandSHA256, DeleteOperationID: cmd.OperationID, ProfileSHA256: cmd.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}
	c.CleanupCommand = &cmd
	c.CleanupReceipt = &hostruntime.CheckpointCleanupResult{Version: 1, Command: cmd, Deleted: deleted, CompletedAt: now, ArtifactsRemoved: !a.w.on("cleanup_no_proof")}
}

// Corrupt the response copy only. Teardown can still read the real fixture.
type alteredCheckpointAPI struct {
	API
	fault string
}

func (a alteredCheckpointAPI) CheckpointAction(ctx context.Context, name, action, machine string) (machines.CheckpointOperation, error) {
	cp, err := a.API.CheckpointAction(ctx, name, action, machine)
	if err == nil && action == "resume" && a.fault == "wrong admission envelope" {
		cmd := *cp.ResumeCommand
		cmd.NodeGeneration = hexN(777, 64)
		cp.ResumeCommand = &cmd
	}
	return cp, err
}

func (a alteredCheckpointAPI) Machine(ctx context.Context, id string) (machines.Machine, error) {
	m, err := a.API.Machine(ctx, id)
	switch {
	case m.ObservedState == "suspended" && a.fault == "suspended disk owner",
		m.ObservedState == "running" && m.Generation >= 3 && a.fault == "resumed disk owner":
		m.OperationID = hexN(780, 32)
	case m.ObservedState == "suspended" && a.fault == "suspended epoch":
		m.AssignmentEpoch++
	case m.ObservedState == "suspended" && a.fault == "suspended node generation":
		m.NodeGenerationSHA256 = hexN(778, 64)
	case m.ObservedState == "running" && m.Generation >= 3 && a.fault == "resumed epoch":
		m.AssignmentEpoch++
	case m.ObservedState == "running" && m.Generation >= 3 && a.fault == "resumed node generation":
		m.NodeGenerationSHA256 = hexN(779, 64)
	}
	return m, err
}

func (a alteredCheckpointAPI) Checkpoint(ctx context.Context, id string) (machines.CheckpointOperation, error) {
	cp, err := a.API.Checkpoint(ctx, id)
	if err != nil {
		return cp, err
	}
	switch cp.State {
	case "suspended":
		switch a.fault {
		case "foreign project":
			cp.ProjectID = "different"
		case "wrong machine":
			cp.MachineID = "different"
		case "wrong node":
			cp.NodeID = "different"
		case "empty suspend":
			cp.SuspendReceipt = &hostruntime.SuspendResult{}
		case "changed exit PID", "reused PID", "changed exit cgroup":
			// Generation 2 is the cold start. Modify only the next exit,
			// keeping an individually valid receipt for the same operation.
			if cp.SuspendCommand.Source.Generation >= 3 {
				r := *cp.SuspendReceipt
				switch a.fault {
				case "changed exit PID":
					r.SourceExit.Runtime.PID++
				case "reused PID":
					r.SourceExit.Runtime.StartTicks++
				case "changed exit cgroup":
					r.SourceExit.Runtime.CgroupInode++
				}
				cp.SuspendReceipt = &r
			}
		case "no exit":
			r := *cp.SuspendReceipt
			r.SourceExit = checkpoint.ExitProof{}
			cp.SuspendReceipt = &r
		}
	case "running":
		switch a.fault {
		case "wrong command preimage":
			cmd := *cp.ResumeCommand
			cmd.Template.Name = "changed"
			cp.ResumeCommand = &cmd
		case "missing resume":
			cp.ResumeReceipt = nil
		case "foreign checkpoint":
			cmd := *cp.ResumeCommand
			r := *cmd.CheckpointResume
			r.Manifest.CheckpointID = hexN(777, 32)
			cmd.CheckpointResume = &r
			cp.ResumeCommand = &cmd
		case "foreign operation":
			cmd := *cp.ResumeCommand
			cmd.OperationID = hexN(778, 32)
			cp.ResumeCommand = &cmd
		case "no runtime":
			r := *cp.ResumeReceipt
			r.Runtime = checkpoint.RuntimeIdentity{}
			cp.ResumeReceipt = &r
		case "wrong assignment":
			cmd := *cp.ResumeCommand
			cmd.AssignmentID = hexN(779, 32)
			cp.ResumeCommand = &cmd
		}
	case "retired":
		if a.fault == "empty collection" && cp.CollectReceipt != nil {
			cp.CollectReceipt = &hostruntime.CheckpointCollectResult{ArtifactsRemoved: true, BackingRemoved: true}
		}
		if a.fault == "empty cleanup" && cp.CleanupReceipt != nil {
			cp.CleanupReceipt = &hostruntime.CheckpointCleanupResult{ArtifactsRemoved: true}
		}
	}
	return cp, nil
}

// Return one intermediate response, followed by the unmodified final
// receipt. Only the response copy changes, so owned cleanup remains possible.
type pendingResumeAPI struct {
	API
	fault string
	polls int
}

func (a *pendingResumeAPI) Checkpoint(ctx context.Context, id string) (machines.CheckpointOperation, error) {
	cp, err := a.API.Checkpoint(ctx, id)
	if err != nil || cp.State != "running" {
		return cp, err
	}
	a.polls++
	if a.polls == 1 {
		cp.State, cp.ResumeReceipt = "resuming", nil
		switch a.fault {
		case "node":
			cp.NodeID = "different"
		case "machine":
			cp.MachineID = "different"
		case "project":
			cp.ProjectID = "different"
		case "missing":
			cp.ResumeCommand = nil
		case "operation":
			cmd := *cp.ResumeCommand
			cmd.OperationID = hexN(777, 32)
			cp.ResumeCommand = &cmd
		}
	}
	return cp, nil
}

func TestPendingResumeMatchesAdmission(t *testing.T) {
	for _, fault := range []string{"valid", "node", "machine", "project", "missing", "operation"} {
		t.Run(fault, func(t *testing.T) {
			parallelSimulation(t)
			w := newWorld()
			d := driver(w, 1)
			api := &pendingResumeAPI{API: d.API, fault: fault}
			d.API = api
			r := d.Run(t.Context())
			if r.Teardown["passed"] != true {
				t.Fatal("owned cleanup failed", r.Failures)
			}
			if fault == "valid" {
				if !r.Passed || api.polls != 2 {
					t.Fatal("valid pending resume refused", r.Failures)
				}
			} else if r.Passed || api.polls != 1 || !failedIDs(r)["M0-10.resume"] || w.hits["observed:resume"] != 0 {
				t.Fatal("contradictory resume poll accepted", api.polls, r.Failures)
			}
		})
	}
}

func TestCheckpointCycleRejectsUnboundEvidence(t *testing.T) {
	for assertion, cases := range map[string][]string{
		"M0-10.suspend":              {"foreign project", "wrong machine", "wrong node", "empty suspend", "no exit", "changed exit PID", "reused PID", "changed exit cgroup", "suspended epoch", "suspended node generation", "suspended disk owner"},
		"M0-10.resume":               {"missing resume", "foreign checkpoint", "foreign operation", "no runtime", "wrong assignment", "wrong admission envelope", "wrong command preimage", "resumed epoch", "resumed node generation", "resumed disk owner"},
		"M0-10.collect":              {"empty collection"},
		"teardown.checkpoint_delete": {"empty cleanup"},
	} {
		for _, fault := range cases {
			t.Run(fault, func(t *testing.T) {
				parallelSimulation(t)
				w := newWorld()
				d := driver(w, 2)
				d.API = alteredCheckpointAPI{d.API, fault}
				report := d.Run(context.Background())
				if report.Passed || !failedIDs(report)[assertion] || report.Teardown["attempted"] != true {
					t.Fatalf("expected %s, got %v", assertion, report.Failures)
				}
				switch fault {
				case "changed exit PID", "reused PID", "changed exit cgroup":
					if len(report.Cycles) != 2 || !report.Cycles[0].Passed || report.Cycles[1].Passed || w.machines[d.source.ID].resumes != 1 ||
						!strings.Contains(strings.Join(report.Cycles[1].Failures, " "), "suspend exit runtime differs from previous resume") {
						t.Fatal("expected runtime mismatch before second resume", report.Failures)
					}
				}
				if fault == "resumed disk owner" || fault == "suspended disk owner" {
					// The conflicting owner is still present on the teardown read.
					// Leave the machine intact until ownership can be established.
					if report.Teardown["passed"] != false || !failedIDs(report)["teardown.read"] || w.machines[d.source.ID].m.ObservedState == "deleted" {
						t.Fatal("cleanup failed to preserve the unverified machine", report.Failures)
					}
					return
				}
				// A refused suspend leaves no trustworthy pin. Cleanup must still
				// run, but cannot be certified against a later response alone.
				wantClean := assertion != "M0-10.suspend" && assertion != "teardown.checkpoint_delete"
				if report.Teardown["passed"] != wantClean || failedIDs(report)["teardown.checkpoint_delete"] == wantClean {
					t.Fatal(report.Teardown, report.Failures)
				}
				if w.machines[d.source.ID].m.ObservedState != "deleted" {
					t.Fatal("cleanup did not run")
				}
			})
		}
	}
}

// No mutation methods are provided. A second stop or delete would panic.
type deletedMachineAPI struct {
	API
	machine machines.Machine
	retired machines.CheckpointOperation
}

func (a deletedMachineAPI) Machine(context.Context, string) (machines.Machine, error) {
	return a.machine, nil
}

func (a deletedMachineAPI) Checkpoint(context.Context, string) (machines.CheckpointOperation, error) {
	return a.retired, nil
}

func TestDeletedMachineRequiresOriginalCleanupEvidence(t *testing.T) {
	for _, fault := range []string{"valid", "missing receipt", "wrong operation", "wrong runtime", "wrong disk owner", "not retired", "substituted manifest"} {
		t.Run(fault, func(t *testing.T) {
			w := newWorld()
			a := fakeAPI{w}
			f := a.add(hexN(4242, 64))
			cp := a.suspend(f)
			d := driver(w, 1)
			d.source, d.sourceAdmission, d.start = f.m, f.m, w.now
			d.r = &Report{Teardown: map[string]any{}}
			d.checkpoint = hostruntime.CheckpointPin{CheckpointID: cp.ID, ManifestSHA256: cp.SuspendReceipt.Manifest.SHA256()}
			if fault == "substituted manifest" {
				// Both final responses agree, but name different bytes than
				// this run's original verified suspension.
				cp.SuspendReceipt.Manifest.Artifacts.Memory.SHA256 = hexN(888, 64)
			}
			f.m.CurrentOperationID = w.id()
			a.resume(f, cp)
			a.cleanup(cp)
			if fault == "wrong disk owner" {
				cp.CleanupCommand.DiskOwnerOperationID = w.id()
				cp.CleanupReceipt.Command = *cp.CleanupCommand
			}
			if !cp.SuspendReceipt.ValidFor(*cp.SuspendCommand) || !cp.CleanupReceipt.ValidFor(*cp.CleanupCommand) {
				t.Fatal("fixture requires internally valid receipts")
			}
			cp.State = "retired"
			f.m.ObservedState, f.m.DesiredState, f.m.RuntimeCurrent = "deleted", "deleted", true
			f.m.LifecycleOperationID = cp.CleanupCommand.OperationID
			if fault == "wrong disk owner" && !cp.CleanupMatchesMachine(f.m) {
				t.Fatal("only Android acceptance requires the original creation operation as disk owner")
			}
			// A runtime first seen on the final inventory read must still
			// reach the observer even though no further mutation is needed.
			d.trackMachine(d.source)
			switch fault {
			case "wrong runtime":
				f.m.CurrentOperationID = w.id()
			case "missing receipt":
				cp.CleanupReceipt = nil
			case "wrong operation":
				f.m.LifecycleOperationID = w.id()
			case "not retired":
				cp.State = "cleaning"
			}
			d.API = deletedMachineAPI{machine: f.m, retired: *cp}
			d.teardown(context.Background())
			if !slices.Equal(d.r.scannedOperations, []string{f.m.OperationID, f.m.CurrentOperationID}) {
				t.Fatalf("incomplete deleted-machine scan: %v", d.r.scannedOperations)
			}
			d.r.finish(w.now)
			want := fault == "valid"
			if d.r.Passed != want || d.r.Teardown["passed"] != want || failedIDs(d.r)["teardown.checkpoint_delete"] == want {
				t.Fatal(d.r.Teardown, d.r.Failures)
			}
		})
	}
}

func TestTeardownRejectsChangedManifestDespiteMatchingCleanup(t *testing.T) {
	w := newWorld()
	w.faults["cleanup_manifest_changed"] = 1
	d := driver(w, 2)
	report := d.Run(context.Background())
	cp := w.cps[d.checkpoint.CheckpointID]
	if cp == nil || !cp.SuspendReceipt.ValidFor(*cp.SuspendCommand) || !cp.CleanupReceipt.ValidFor(*cp.CleanupCommand) {
		t.Fatal("fixture requires internally valid receipts")
	}
	if report.Passed || !failedIDs(report)["teardown.checkpoint_delete"] || report.Teardown["passed"] != false {
		t.Fatalf("changed manifest accepted: %v", report.Failures)
	}
}

// Corrupt only the final source inventory, leaving the cleanup receipt intact.
type terminalSourceAPI struct {
	fakeAPI
	fault string
}

func (a terminalSourceAPI) Machine(ctx context.Context, id string) (machines.Machine, error) {
	m, err := a.fakeAPI.Machine(ctx, id)
	if err == nil && m.ObservedState == "deleted" && a.w.machines[id].phase != "fork" {
		switch a.fault {
		case "held":
			m.CheckpointHeld = true
		case "stale":
			m.RuntimeCurrent = false
		case "desired":
			m.DesiredState = "running"
		case "creation":
			m.OperationID = a.w.id()
		case "project":
			m.ProjectID = a.w.id()
		case "node":
			m.NodeID = "elsewhere"
		case "cleanup":
			m.LifecycleOperationID = a.w.id()
		case "runtime":
			m.CurrentOperationID = a.w.id()
		}
	}
	return m, err
}

func TestSourceDeletionInventory(t *testing.T) {
	for _, fault := range []string{"valid", "stale", "held", "desired", "creation", "project", "node", "cleanup", "runtime"} {
		t.Run(fault, func(t *testing.T) {
			w := newWorld()
			n := 1
			if fault == "desired" {
				n = 100
			}
			d := driver(w, n)
			d.API = terminalSourceAPI{fakeAPI{w}, fault}
			r := d.Run(context.Background())
			want := fault == "valid"
			if len(r.Cycles) != n || !r.Cycles[n-1].Passed || r.Passed != want || r.Teardown["passed"] != want ||
				failedIDs(r)["teardown.deleted"] == want || !slices.Equal(r.scannedOperations, d.operations) {
				t.Fatal(r.Teardown, r.Failures)
			}
			if fault == "desired" {
				checkSavedDeletionFailure(t, r)
			}
		})
	}
}

func checkSavedDeletionFailure(t *testing.T, r *Report) {
	t.Helper()
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	// Missing verdicts must not decode as a successful reproduction of the failure.
	var saved struct {
		Passed     *bool
		Requested  int `json:"requested_cycles"`
		Cycles     []Cycle
		Teardown   struct{ Passed *bool }
		Assertions []struct {
			ID     string
			Passed *bool
		}
		Failures []string
	}
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Passed == nil || *saved.Passed || saved.Teardown.Passed == nil || *saved.Teardown.Passed ||
		saved.Requested != 100 || len(saved.Cycles) != 100 {
		t.Fatal("report.json must show a failed run and teardown after 100 cycles")
	}
	for i, c := range saved.Cycles {
		if c.Cycle != i+1 || !c.Passed || len(c.Failures) != 0 {
			t.Fatalf("report.json lost successful cycle %d", i+1)
		}
	}
	var deletionFailed bool
	for _, a := range saved.Assertions {
		if a.ID == "teardown.deleted" {
			deletionFailed = a.Passed != nil && !*a.Passed
		}
	}
	if !deletionFailed || len(saved.Failures) != 1 || !strings.HasPrefix(saved.Failures[0], "teardown.deleted:") {
		t.Fatalf("report.json must attribute the failure to teardown.deleted: %v", saved.Failures)
	}

	md := r.Markdown()
	_, row, found := strings.Cut(md, "`"+r.RunID+"` teardown.deleted |")
	row, _, _ = strings.Cut(row, "\n")
	if !found || !strings.HasSuffix(row, "| **FAIL** |") ||
		!strings.Contains(md, "- Run ID / result: `"+r.RunID+"` / **FAILED**") ||
		!strings.Contains(md, "Repeated Android cycles: requested 100, attempted 100, passed 100, failed 0.") ||
		!strings.Contains(md, "\n- teardown.deleted:") {
		t.Fatal("report.md must distinguish 100 successful cycles from the failed source deletion and run")
	}
}

func TestAlreadyDeletedSourceInventory(t *testing.T) {
	for _, retained := range []bool{false, true} {
		for _, fault := range []string{"valid", "stale", "held", "desired", "creation"} {
			w := newWorld()
			a := fakeAPI{w}
			f := a.add(hexN(4242, 64))
			d := driver(w, 1)
			d.source, d.sourceAdmission, d.start = f.m, f.m, w.now
			d.r = &Report{Teardown: map[string]any{}}
			api := deletedMachineAPI{}
			if retained {
				cp := a.suspend(f)
				d.checkpoint = hostruntime.CheckpointPin{CheckpointID: cp.ID, ManifestSHA256: cp.SuspendReceipt.Manifest.SHA256()}
				a.cleanup(cp)
				cp.State = "retired"
				api.retired = *cp
				f.m.LifecycleOperationID = cp.CleanupCommand.OperationID
			}
			f.m.ObservedState, f.m.DesiredState, f.m.RuntimeCurrent = "deleted", "deleted", true
			switch fault {
			case "held":
				f.m.CheckpointHeld = true
			case "stale":
				f.m.RuntimeCurrent = false
			case "desired":
				f.m.DesiredState = "running"
			case "creation":
				f.m.OperationID = w.id()
			}
			api.machine = f.m
			d.API = api
			d.teardown(context.Background())
			want := fault == "valid"
			if d.r.Teardown["passed"] != want || failedIDs(d.r)["teardown.read"] == want || len(d.r.scannedOperations) == 0 {
				t.Fatalf("retained=%t fault=%s: %v", retained, fault, d.r.Failures)
			}
		}
	}
}

func TestCleanupRequiresEveryAndroidCheckpoint(t *testing.T) {
	for _, fault := range []string{"cleanup_omit_previous", "cleanup_change_previous", "cleanup_extra", "interrupted"} {
		t.Run(fault, func(t *testing.T) {
			w := newWorld()
			if fault == "interrupted" {
				w.faults["clock_skew"] = 2
				w.faults["cleanup_omit_previous"] = -1
			} else {
				w.faults[fault] = -1
			}
			d := driver(w, 2)
			r := d.Run(t.Context())
			cp := w.cps[d.checkpoint.CheckpointID]
			if cp == nil || cp.CleanupCommand == nil || cp.CleanupReceipt == nil || !cp.CleanupReceipt.ValidFor(*cp.CleanupCommand) {
				t.Fatal("need a self-consistent cleanup receipt")
			}
			if len(r.Cycles) != 2 || r.Cycles[1].Passed != (fault != "interrupted") || r.Passed || r.Teardown["passed"] != false || !failedIDs(r)["teardown.checkpoint_delete"] {
				t.Fatal("incomplete or foreign cleanup credited", r.Failures)
			}
		})
	}
}

func TestCleanupOrdersAndroidCheckpointsByID(t *testing.T) {
	r := run(t, map[string]int{"reverse_checkpoint_ids": -1}, 2)
	if !r.Passed || r.Teardown["passed"] != true || len(r.Cycles) != 2 || r.Cycles[0].CheckpointID <= r.Cycles[1].CheckpointID {
		t.Fatal("out-of-order checkpoint cleanup", r.Failures)
	}
}
