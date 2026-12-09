package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// m5G3Shape is the M5 install tool's SHAPE, the minimal Linux profile
// (scripts/lab/m5_lab02_install.py), whose helper fleet is exactly one machine
// of compute (1 vCPU, 1024 MiB) and CHAIN_DISK_MIB = 25472 of disk, with a
// one-machine qualification reserve.
var m5G3Shape = runtimeprofile.Shape{Version: 1, VCPUs: 1, MemoryMiB: 512, OverheadMiB: 512, DiskMiB: 3072, SnapshotMiB: 512, PidsMax: 64}

const m5G3ChainDiskMiB = 25472

// m5G3SuspendDiskMiB is the helper's disk after the K.1 successor suspend.
const m5G3SuspendDiskMiB = 21824

// observeSuccessorCompatibility stands in for the host's KVM/Firecracker
// compatibility observation (the seam #483 added); every other stage is real.
func observeSuccessorCompatibility(c ResumeCommand) func(context.Context, Profile) (checkpoint.Compatibility, error) {
	return func(context.Context, Profile) (checkpoint.Compatibility, error) { return c.CurrentCompatibility, nil }
}

// transitionSuccessorChain is the M5 runbook state after K.1's successor
// suspend: the F.3 predecessor retired and disposed (F.4/F.5), the transition
// launched (I.5) and suspended into its successor capture, on the G3 shape.
type transitionSuccessorChain struct {
	m         *PersistentManager
	r         TransitionResumeResult
	owner     checkpoint.TransitionOwnership
	successor SuspendResult
	resume    ResumeCommand
	fleet     *PersistentFleet
	host      *[]int64 // host capacity checks, in 768 MiB units: memory, disk
	copyMiB   int64
	machine   int64
}

func transitionSuccessorChainFixture(t *testing.T, diskLimit int64) transitionSuccessorChain {
	t.Helper()
	shape := m5G3Shape
	m, r, _ := transitionExecutionOnDiskFixtureWith(t, checkpointFixtureOptions{shape: &shape, profileArtifacts: true}, nil, true)
	successor, owner := writeTransitionSuccessor(t, m, r)
	src := successor.Manifest.Source
	resume := ResumeCommand{Version: 1, ProfileSHA256: profileHash(m.p), Manifest: successor.Manifest, ManifestSHA256: successor.Manifest.SHA256(), Identity: checkpoint.ResumeIdentity{OperationID: strings.Repeat("a1", 16), MachineGeneration: src.Generation + 1, AssignmentID: strings.Repeat("b2", 16), AssignmentEpoch: 1, NodeGenerationSHA256: src.NodeGenerationSHA256}, CurrentCompatibility: successor.Manifest.Compatibility, IssuedAt: successor.CompletedAt.Add(time.Second)}
	if !resume.Valid() {
		t.Fatal("invalid successor resume command")
	}
	// The fleet routes this owner as the helper does: the creating start, the
	// claimed-then-retired F.3 resume and the transition launch.
	base := t.TempDir()
	fp := m.p
	fp.Workspace = base
	dir := filepath.Join(base, "fleet")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	g, err := readCheckpointAccountingProjection(context.Background(), m.p)
	if err != nil || len(g.resumes) != 1 {
		t.Fatal("predecessor resume", len(g.resumes), err)
	}
	ownerID := src.DiskOwnerOperationID
	routes := map[string]string{ownerID: r.Command.Manifest.Source.StartCommandSHA256, r.Command.Identity.OperationID: r.Command.SHA256()}
	for id, c := range g.resumes {
		routes[id] = c.SHA256()
	}
	for id, hash := range routes {
		v := fleetEntry{Version: 1, Owner: ownerID, OperationID: id, CommandSHA256: hash, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), RuntimeUID: 200000, RuntimeGID: 200000, NetworkMode: "isolated_no_nic", ProfileSHA256: profileHash(fp)}
		if err = writeExclusive(dir, id+".json", v); err != nil {
			t.Fatal(err)
		}
	}
	limits := FleetLimits{UIDBase: 200000, GIDBase: 200000, VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryBudgetMiB(), DiskMiB: diskLimit}
	// G3 enables the qualification lane with a one-machine reserve. The host
	// memory/filesystem check is the install tool's own sizing (data-fs); it is
	// recorded here instead of statfs'ing the test filesystem.
	lane := qualificationLaneProfile(fp)
	if err = os.Mkdir(lane.Workspace, 0700); err != nil {
		t.Fatal(err)
	}
	host := &[]int64{}
	qualification := &qualificationLane{profile: lane, reserve: QualificationReserve{VCPUs: shape.VCPUs, MemoryMiB: shape.MemoryBudgetMiB(), DiskMiB: shape.DiskBudgetMiB()}, residue: func(context.Context, Profile) error { return nil }, capacity: func(_ string, memory, disk int64) error {
		*host = append(*host, memory, disk)
		return nil
	}}
	fleet := &PersistentFleet{ctx: context.Background(), p: fp, limits: limits, dir: dir, qualification: qualification, managers: map[string]*PersistentManager{ownerID: m}}
	t.Cleanup(func() {
		if fleet.runtimeLock != nil {
			fleet.runtimeLock.Close()
		}
	})
	return transitionSuccessorChain{m: m, r: r, owner: owner, successor: successor, resume: resume, fleet: fleet, host: host, copyMiB: shape.MemoryMiB + shape.DiskMiB + 64, machine: shape.DiskBudgetMiB()}
}

// suspendedLive is the manager state Suspend leaves behind on the live helper.
func (c transitionSuccessorChain) suspendedLive() {
	c.m.active = PersistentStatus{State: "suspended", OperationID: c.r.Command.Identity.OperationID, CommandSHA256: c.r.Command.SHA256(), GuestBootID: c.r.Status.GuestBootID}
}

// reopened is a manager with no session or lock, as after a helper restart.
func (c transitionSuccessorChain) reopened(t *testing.T) {
	t.Helper()
	if c.m.lock != nil {
		c.m.lock.Close()
		c.m.lock = nil
	}
	c.m.active = PersistentStatus{}
}

func (c transitionSuccessorChain) usage(t *testing.T) (int64, fleetResources) {
	t.Helper()
	entries, err := c.fleet.entries()
	if err != nil {
		t.Fatal(err)
	}
	active, _, resources, err := c.fleet.resourceUsage(entries)
	if err != nil {
		t.Fatal("fleet usage", err)
	}
	return active, resources
}

func resumeStage(err error) string {
	stage, _, _ := CheckpointResumeDiagnostic(err)
	return stage
}

// The helper side of K.1: the successor suspend leaves no compute held and the
// ordinary resume of the successor passes every fleet and manager gate on a
// fleet sized as G3. With only the host compatibility observation substituted,
// it claims the successor and writes its intent; the first refusal is the
// backend's own free-space check on this non-XFS test filesystem
// (backend_start), after the durable claim, as an F.3-style fault would be.
func TestTransitionSuccessorOrdinaryResumeOnG3SizedFleet(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected checkpoint fixtures require Linux root")
	}
	for _, mode := range []string{"live", "reopened"} {
		t.Run(mode, func(t *testing.T) {
			c := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
			if mode == "live" {
				c.suspendedLive()
			} else {
				c.reopened(t)
			}
			g, err := readCheckpointAccountingProjection(context.Background(), c.m.p)
			if err != nil || g.active || !transitionHistorySettled(g) {
				t.Fatal("successor-suspended transition still holds compute or is unsettled", g.active, err)
			}
			if _, err = readCheckpointProjection(context.Background(), c.m.p); !errors.Is(err, ErrRecoveryRequired) {
				t.Fatal("legacy consumers lost the transition fence", err)
			}
			if active, r := c.usage(t); active != 0 || r.VCPUs != 0 || r.MemoryMiB != 0 || r.DiskMiB != c.machine+5*c.copyMiB || r.DiskMiB != m5G3SuspendDiskMiB {
				t.Fatal("K.1 suspend accounting", active, r)
			}
			_, err = c.fleet.resume(context.Background(), c.resume, observeSuccessorCompatibility(c.resume))
			if stage := resumeStage(err); stage != "backend_start" {
				t.Fatalf("successor resume stopped at %s: %v", stage, err)
			}
			// Admission reserved the route; the real claim and intent exist.
			if _, err = os.Stat(filepath.Join(c.fleet.dir, c.resume.Identity.OperationID+".json")); err != nil {
				t.Fatal("resume route", err)
			}
			store, err := checkpoint.OpenReader(filepath.Join(c.m.p.Workspace, "checkpoint-artifacts"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			o, err := store.Ownership(context.Background(), c.successor.Manifest.CheckpointID, c.successor.Manifest.SHA256())
			if err != nil || o.Phase != "resume_claimed" || o.Resume == nil || *o.Resume != c.resume.ResumeIdentity() {
				t.Fatal("successor claim", o.Phase, err)
			}
			if _, err = os.Stat(filepath.Join(c.m.p.Workspace, "persistent-checkpoints", c.resume.Identity.OperationID+".resume-intent.json")); err != nil {
				t.Fatal("resume intent", err)
			}
			if active, r := c.usage(t); active != 1 || r.VCPUs != m5G3Shape.VCPUs || r.MemoryMiB != m5G3Shape.MemoryBudgetMiB() || r.DiskMiB != m5G3ChainDiskMiB {
				t.Fatal("claimed resume accounting", active, r)
			}
			// The host check saw one machine plus the qualification reserve.
			units := func(mib int64) int64 { return (mib + 767) / 768 }
			if want := []int64{units(2 * m5G3Shape.MemoryBudgetMiB()), units(m5G3ChainDiskMiB + m5G3Shape.DiskBudgetMiB())}; len(*c.host) != 2 || (*c.host)[0] != want[0] || (*c.host)[1] != want[1] {
				t.Fatal("host capacity check", *c.host, want)
			}
		})
	}
	// Collecting the old capture first (K.2 before K.1's resume) is accepted too
	// and leaves less disk held; the runbook keeps the resume first.
	t.Run("collected-first", func(t *testing.T) {
		c := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
		c.suspendedLive()
		g, err := readCheckpointAccountingProjection(context.Background(), c.m.p)
		if err != nil {
			t.Fatal(err)
		}
		refs, complete := checkpointOwnerDisposalRefs(g, c.owner.PriorOwnership)
		if !complete {
			t.Fatal("predecessor disposal absent")
		}
		collect := TransitionCollectCommand{Version: 1, OperationID: strings.Repeat("c3", 16), Resume: c.r, ExpectedOwnership: c.owner, Successor: c.successor, PriorDisposals: refs, IssuedAt: c.successor.CompletedAt.Add(time.Second)}
		if _, err = c.m.CollectTransitionCheckpoint(context.Background(), collect); err != nil {
			t.Fatal("collection before resume", err)
		}
		if active, r := c.usage(t); active != 0 || r.DiskMiB != c.machine+2*c.copyMiB {
			t.Fatal("collected accounting", active, r)
		}
		_, err = c.fleet.resume(context.Background(), c.resume, observeSuccessorCompatibility(c.resume))
		if stage := resumeStage(err); stage != "backend_start" {
			t.Fatalf("resume after collection stopped at %s: %v", stage, err)
		}
	})
	t.Run("disk-below-chain", func(t *testing.T) {
		c := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB-1)
		c.suspendedLive()
		_, err := c.fleet.resume(context.Background(), c.resume, observeSuccessorCompatibility(c.resume))
		if stage := resumeStage(err); stage != "fleet_capacity" || !errors.Is(err, ErrBusy) || len(*c.host) != 0 {
			t.Fatalf("one MiB below the G3 chain accepted: %s %v %v", stage, err, *c.host)
		}
		if _, err = os.Stat(filepath.Join(c.fleet.dir, c.resume.Identity.OperationID+".json")); !os.IsNotExist(err) {
			t.Fatal("refused admission wrote a route", err)
		}
	})
}

// K.1 to K.3 on the helper, in the runbook order: successor ordinary resume
// (real admission, claim and intent; the VMM launch replayed as the backend and Resume record it),
// lookup replay, K.2 collection of the old capture while the successor runs,
// K.3 ordinary stop, inspection and final transition cleanup.
func TestTransitionSuccessorLifecycleThroughCleanup(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected checkpoint fixtures require Linux root")
	}
	transitionSuccessorLifecycleThroughCleanup(t, transitionSuccessorChainFixture(t, m5G3ChainDiskMiB))
}

// transitionSuccessorLifecycleThroughCleanup runs K.1 to K.3 on c and returns
// the K.3 cleanup command; the helper is stopped and reopened at the end.
func transitionSuccessorLifecycleThroughCleanup(t *testing.T, c transitionSuccessorChain) TransitionCleanupCommand {
	t.Helper()
	ctx := context.Background()
	c.suspendedLive()
	if _, err := c.fleet.resume(ctx, c.resume, observeSuccessorCompatibility(c.resume)); resumeStage(err) != "backend_start" {
		t.Fatal("successor resume admission and claim", err)
	}
	m, rc := c.m, c.resume
	id, pin := rc.Manifest.CheckpointID, rc.ManifestSHA256
	dir := filepath.Join(m.p.Workspace, "persistent-checkpoints")
	store, err := m.openTestOwnedCheckpointStore()
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	// Resume claimed and wrote its intent; the VMM launch it would have made
	// is replayed below exactly as the backend and Resume record it.
	shape := m5G3Shape
	status := observationFixture()
	status.RuntimeProfile = &shape
	status.RuntimeProfileSHA256 = shape.SHA256()
	status.Evidence.CgroupLimits = runtimeCgroupLimits(shape)
	status.OperationID = rc.Identity.OperationID
	status.CommandSHA256 = rc.SHA256()
	status.ProfileSHA256 = rc.ProfileSHA256
	status.StartedAt = rc.IssuedAt.Add(time.Second)
	runtime := checkpointRuntimeFixture(rc.Identity.OperationID, rc.SHA256(), rc.CurrentCompatibility.HostBootID)
	runtime.PID = 2000000200
	// The backend's prepared/launched ownership and restored backing tree.
	_, prepared := ownershipFixture(t)
	prepared.OperationID = rc.Identity.OperationID
	prepared.CommandSHA256 = rc.SHA256()
	prepared.ProfileSHA256 = rc.ProfileSHA256
	prepared.RuntimeProfileSHA256 = m.p.RuntimeShape().SHA256()
	prepared.RuntimeUID = m.p.UID
	prepared.RuntimeGID = m.p.GID
	prepared.BootID = runtime.HostBootID
	prepared.Cgroup = ObjectIdentity{runtime.CgroupDevice, runtime.CgroupInode}
	prepared = transitionCleanupRuntimeTree(t, m.p, prepared, rc.Manifest, true)
	if err = writePersistentPrepared(m.p.Workspace, prepared); err != nil {
		t.Fatal(err)
	}
	preparedHash, _ := prepared.SHA256()
	if err = writePersistentLaunched(m.p.Workspace, prepared, LaunchedOwnership{Version: 1, Scope: "persistent_linux_launch", OperationID: prepared.OperationID, PreparedSHA256: preparedHash, Process: ProcessIdentity{runtime.PID, runtime.StartTicks}, Executable: ObjectIdentity{1, 9}, LaunchedAt: prepared.PreparedAtUTC.Add(time.Second)}); err != nil {
		t.Fatal(err)
	}
	result := ResumeResult{Version: 1, Command: rc, Status: status, Runtime: runtime, CompletedAt: status.StartedAt.Add(time.Second)}
	if err = result.ValidateFor(rc); err != nil {
		t.Fatal("resume result fixture", err)
	}
	_, err = store.RecordResumeRunning(ctx, id, pin, rc.ResumeIdentity(), runtime)
	store.Close() // release a fixture-taken owner lock before the fleet runs
	if err != nil {
		t.Fatal(err)
	}
	if err = writeExclusive(dir, rc.Identity.OperationID+".resumed.json", result); err != nil {
		t.Fatal(err)
	}
	backend := &transitionTerminalBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}, runtime: runtime}
	m.session = backend
	m.active = status

	replay, found, err := c.fleet.LookupResume(ctx, rc)
	if err != nil || !found || replay.Command.SHA256() != rc.SHA256() {
		t.Fatal("successor resume lookup", found, err)
	}
	if replay, err = c.fleet.Resume(ctx, rc); err != nil || replay.Runtime != runtime {
		t.Fatal("successor resume replay", err)
	}
	if active, r := c.usage(t); active != 1 || r.VCPUs != shape.VCPUs || r.MemoryMiB != shape.MemoryBudgetMiB() || r.DiskMiB != m5G3ChainDiskMiB {
		t.Fatal("running successor accounting", active, r)
	}

	// K.2: collect the old capture while the successor runs.
	g, err := readCheckpointAccountingProjection(ctx, m.p)
	if err != nil {
		t.Fatal(err)
	}
	refs, complete := checkpointOwnerDisposalRefs(g, c.owner.PriorOwnership)
	if !complete {
		t.Fatal("predecessor disposal absent")
	}
	collect := TransitionCollectCommand{Version: 1, OperationID: strings.Repeat("c3", 16), Resume: c.r, ExpectedOwnership: c.owner, Successor: c.successor, PriorDisposals: refs, IssuedAt: result.CompletedAt.Add(time.Second)}
	if _, err = m.CollectTransitionCheckpoint(ctx, collect); err != nil {
		t.Fatal("K.2 collection with a running successor", err)
	}
	if active, r := c.usage(t); active != 1 || r.VCPUs != shape.VCPUs || r.DiskMiB != m5G3ChainDiskMiB-3*c.copyMiB {
		t.Fatal("K.2 accounting", active, r)
	}

	// K.3: ordinary stop, inspection of its receipt, final cleanup.
	stopID := strings.Repeat("d4", 16)
	stopped, err := m.StopAuthorized(ctx, rc.Identity.OperationID, rc.SHA256(), stopID)
	if err != nil || stopped.State != "stopped" || backend.shutdowns != 1 || backend.stops != 1 {
		t.Fatal("K.3 ordinary stop", err)
	}
	if again, err := m.StopAuthorized(ctx, rc.Identity.OperationID, rc.SHA256(), stopID); err != nil || snapshotHash(again) != snapshotHash(stopped) {
		t.Fatal("ordinary stop replay", err)
	}
	if inspected, err := m.Inspect(ctx, rc.Identity.OperationID); err != nil || snapshotHash(inspected) != snapshotHash(stopped) {
		t.Fatal("stopped successor inspection", err)
	}
	if active, r := c.usage(t); active != 0 || r.VCPUs != 0 || r.DiskMiB != m5G3ChainDiskMiB-3*c.copyMiB {
		t.Fatal("stopped successor accounting", active, r)
	}
	g, err = readCheckpointAccountingProjection(ctx, m.p)
	if err != nil {
		t.Fatal(err)
	}
	src := c.r.Command.Manifest.Source
	pins := []CheckpointPin{{c.r.Command.Manifest.CheckpointID, c.r.Command.ManifestSHA256}, {id, pin}}
	sort.Slice(pins, func(i, j int) bool { return pins[i].CheckpointID < pins[j].CheckpointID })
	cleanup := TransitionCleanupCommand{Version: 1, OperationID: strings.Repeat("e5", 16), NodeGenerationSHA256: rc.Identity.NodeGenerationSHA256, MachineID: src.MachineID, NodeID: src.NodeID, StartOperationID: rc.Identity.OperationID, StartCommandSHA256: rc.SHA256(), DiskOwnerOperationID: src.DiskOwnerOperationID, ProfileSHA256: rc.ProfileSHA256, Checkpoints: pins, Transitions: []TransitionCleanupEdge{{Resume: c.r.Command, Ownership: c.owner}}, ResumeDisposals: refs, IssuedAt: time.Now().UTC()}
	if !cleanup.Valid() || !transitionCleanupMatches(cleanup, profileHash(m.p), g) {
		t.Fatal("cleanup command does not bind the K.3 lineage", cleanup.Valid())
	}
	done, err := m.CleanupTransitionCheckpoint(ctx, cleanup)
	if err != nil || !done.ValidFor(cleanup) {
		t.Fatal("K.3 cleanup", err)
	}
	if again, err := m.CleanupTransitionCheckpoint(ctx, cleanup); err != nil || snapshotHash(again) != snapshotHash(done) {
		t.Fatal("K.3 cleanup replay", err)
	}
	if active, r := c.usage(t); active != 0 || r != (fleetResources{}) {
		t.Fatal("cleaned machine still accounted", active, r)
	}
	// Teardown r4 (G10) stops the helper after K.3 and refuses any exit but
	// status 0: the service shutdown over the cleaned lineage, live and after
	// a restart, must close without a recovery error.
	if m.session != nil {
		t.Fatal("session left after K.3")
	}
	m.mu.Lock()
	err = m.stopLocked()
	m.mu.Unlock()
	if err != nil {
		t.Fatal("helper shutdown after K.3 cleanup", err)
	}
	c.reopened(t)
	m.mu.Lock()
	err = m.stopLocked()
	m.mu.Unlock()
	if err != nil {
		t.Fatal("restarted helper shutdown after K.3 cleanup", err)
	}
	return cleanup
}

// Settlement is exactly the successor suspend edge. Every other transition
// record, or a successor capture that did not finish, keeps compute held and
// the ordinary consumers fenced.
func TestTransitionSuccessorSettlementIsExact(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected checkpoint fixtures require Linux root")
	}
	ctx := context.Background()
	t.Run("running-transition", func(t *testing.T) {
		m, _, _ := transitionExecutionOnDiskFixtureWith(t, checkpointFixtureOptions{shape: &m5G3Shape, profileArtifacts: true}, nil, true)
		g, err := readCheckpointAccountingProjection(ctx, m.p)
		if err != nil || !g.active || transitionHistorySettled(g) {
			t.Fatal("running transition released compute", g.active, err)
		}
		if _, err = readCheckpointSuccessorProjection(ctx, m.p); !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("ordinary consumer opened beside a running transition", err)
		}
	})
	t.Run("successor-receipt-missing", func(t *testing.T) {
		c := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
		// Suspend crashed after the transition exit but before its receipt.
		if err := os.Remove(filepath.Join(c.m.p.Workspace, "persistent-checkpoints", c.successor.Command.Source.SuspendOperationID+".suspended.json")); err != nil {
			t.Fatal(err)
		}
		g, err := readCheckpointAccountingProjection(ctx, c.m.p)
		if err != nil || !g.active || transitionHistorySettled(g) {
			t.Fatal("unfinished successor capture released compute", g.active, err)
		}
		c.suspendedLive()
		if _, err = c.fleet.Resume(ctx, c.resume); err == nil {
			t.Fatal("resume accepted without a successor receipt")
		}
	})
	c := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
	base, err := readCheckpointAccountingProjection(ctx, c.m.p)
	if err != nil || !transitionHistorySettled(base) {
		t.Fatal("settled fixture", err)
	}
	source := c.r.Command.Manifest.Source.SuspendOperationID
	tid := c.r.Command.Identity.OperationID
	cases := map[string]func(g *checkpointProjection){
		"owner-running": func(g *checkpointProjection) {
			o := g.transitionOwners[source]
			o.Phase = "transition_running"
			g.transitionOwners = map[string]checkpoint.TransitionOwnership{source: o}
		},
		"owner-runtime-absent": func(g *checkpointProjection) {
			o := g.transitionOwners[source]
			o.Runtime = nil
			g.transitionOwners = map[string]checkpoint.TransitionOwnership{source: o}
		},
		"owner-unlaunched-retirement": func(g *checkpointProjection) {
			o := g.transitionOwners[source]
			o.UnlaunchedRetirement = &checkpoint.TransitionResumeRetirement{Version: 1, ClaimSHA256: o.ClaimSHA256(), RetiredAt: time.Now().UTC()}
			g.transitionOwners = map[string]checkpoint.TransitionOwnership{source: o}
		},
		"owner-ambiguous-retirement": func(g *checkpointProjection) {
			o := g.transitionOwners[source]
			o.AmbiguousRetirement = &checkpoint.TransitionAmbiguousRetirement{Version: 1, ClaimSHA256: o.ClaimSHA256()}
			g.transitionOwners = map[string]checkpoint.TransitionOwnership{source: o}
		},
		"owner-runtime-substituted": func(g *checkpointProjection) {
			o := g.transitionOwners[source]
			runtime := *o.Runtime
			runtime.StartTicks++
			o.Runtime = &runtime
			g.transitionOwners = map[string]checkpoint.TransitionOwnership{source: o}
		},
		"transition-stopped": func(g *checkpointProjection) {
			g.stopped = map[string]PersistentStatus{tid: c.r.Status}
		},
		"unowned-transition-resume": func(g *checkpointProjection) {
			resumes := map[string]TransitionResumeCommand{}
			for id, r := range base.transitionResumes {
				resumes[id] = r
			}
			resumes[strings.Repeat("f6", 16)] = c.r.Command
			g.transitionResumes = resumes
		},
		"owner-transition-disposal": func(g *checkpointProjection) {
			o := g.transitionOwners[source]
			o.TransitionDisposal = &checkpoint.ResumeRetirementDisposalReference{Version: 1}
			g.transitionOwners = map[string]checkpoint.TransitionOwnership{source: o}
		},
		"terminated-result": func(g *checkpointProjection) {
			g.transitionTerminated = map[string]TransitionTerminalResult{tid: {}}
		},
		"exit-substituted": func(g *checkpointProjection) {
			exit := g.exited[tid]
			exit.ReceiptSHA256 = strings.Repeat("0", 64)
			g.exited = map[string]checkpoint.ExitProof{tid: exit}
		},
		"successor-absent": func(g *checkpointProjection) {
			suspended := map[string]SuspendResult{}
			for id, s := range g.suspended {
				if id != c.successor.Command.Source.SuspendOperationID {
					suspended[id] = s
				}
			}
			g.suspended = suspended
		},
		"transition-stop": func(g *checkpointProjection) {
			g.stops = map[string]checkpointStopIntent{tid: {Version: 1, StopOperationID: strings.Repeat("d4", 16), Runtime: c.r.Runtime}}
		},
		"terminal-intent": func(g *checkpointProjection) {
			g.transitionTerminals = map[string]TransitionTerminalCommand{tid: {}}
		},
		"ambiguous-intent": func(g *checkpointProjection) {
			g.transitionAmbiguousIntents = map[string]TransitionAmbiguousCommand{tid: {}}
		},
		"unclaimed-authorization": func(g *checkpointProjection) {
			a := g.transitionAuthorizations[tid]
			g.transitionAuthorizations = map[string]TransitionExecutionAuthorization{tid: a, strings.Repeat("f6", 16): a}
		},
		"predecessor-disposal-unbound": func(g *checkpointProjection) {
			disposed := map[string]TransitionPredecessorDisposalResult{}
			for id, r := range base.transitionPredecessorDisposed {
				disposed[id] = r
			}
			var r TransitionPredecessorDisposalResult
			r.Command.Transition = c.r.Command
			r.Command.Transition.Identity.OperationID = strings.Repeat("f6", 16)
			disposed[strings.Repeat("f7", 16)] = r
			g.transitionPredecessorDisposed = disposed
		},
		// Review additions: the successor count, its intent, and a second
		// transition that is not settled.
		"two-successors": func(g *checkpointProjection) {
			suspends, suspended := map[string]SuspendCommand{}, map[string]SuspendResult{}
			for id, s := range g.suspends {
				suspends[id] = s
			}
			for id, s := range g.suspended {
				suspended[id] = s
			}
			second := c.successor
			second.Command.Source.SuspendOperationID = strings.Repeat("f8", 16)
			suspends[second.Command.Source.SuspendOperationID] = second.Command
			suspended[second.Command.Source.SuspendOperationID] = second
			g.suspends, g.suspended = suspends, suspended
		},
		"successor-intent-absent": func(g *checkpointProjection) {
			suspends := map[string]SuspendCommand{}
			for id, s := range g.suspends {
				if id != c.successor.Command.Source.SuspendOperationID {
					suspends[id] = s
				}
			}
			g.suspends = suspends
		},
		"second-transition-running": func(g *checkpointProjection) {
			other := g.transitionOwners[source]
			other.Phase = "transition_running"
			other.ResumeExit = nil
			other.Resume.OperationID = strings.Repeat("f9", 16)
			g.transitionOwners = map[string]checkpoint.TransitionOwnership{source: g.transitionOwners[source], strings.Repeat("fa", 16): other}
		},
	}
	// These leave the owner's own successor edge intact; only the history
	// around it is unbound. Every other case breaks the edge itself, which
	// also keeps the owner's compute held.
	historyOnly := map[string]bool{"unclaimed-authorization": true, "unowned-transition-resume": true, "predecessor-disposal-unbound": true, "terminated-result": true, "second-transition-running": true}
	if !transitionSuccessorSettled(base, base.transitionOwners[source]) {
		t.Fatal("settled owner refused")
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			g := base
			mutate(&g)
			if transitionHistorySettled(g) {
				t.Fatal("unsettled history accepted")
			}
			if settled := transitionSuccessorSettled(g, g.transitionOwners[source]); settled != historyOnly[name] {
				t.Fatal("owner settlement", settled)
			}
		})
	}
}

// Only the settled successor is an ordinary checkpoint: an ordinary resume of
// the capture the transition consumed is refused before any claim.
func TestTransitionConsumedCaptureNeverResumes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("protected checkpoint fixtures require Linux root")
	}
	c := transitionSuccessorChainFixture(t, m5G3ChainDiskMiB)
	g, err := readCheckpointAccountingProjection(context.Background(), c.m.p)
	if err != nil {
		t.Fatal(err)
	}
	var old ResumeCommand
	for _, r := range g.resumes {
		old = r
	}
	old.Identity.OperationID = strings.Repeat("a8", 16)
	old.Identity.AssignmentID = strings.Repeat("b9", 16)
	if !old.Valid() {
		t.Fatal("invalid consumed-capture resume")
	}
	source := old.Manifest.Source
	c.m.active = PersistentStatus{State: "suspended", OperationID: source.StartOperationID, CommandSHA256: source.StartCommandSHA256, GuestBootID: source.GuestBootID}
	_, err = c.m.Resume(context.Background(), old)
	if stage := resumeStage(err); stage != "manager_projection" || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatalf("consumed capture reached %s: %v", stage, err)
	}
}
