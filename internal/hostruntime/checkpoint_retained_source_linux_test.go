//go:build linux

package hostruntime

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// exitedSourceBackend is the source backend of a running persistent machine as
// Suspend drives it: it captures, CheckpointExit proves the owned process gone,
// and the suspending helper then keeps it as m.session. It owns no process.
// unproven models a session that never reports an exit proof (for example one
// whose process may still run).
type exitedSourceBackend struct {
	t        *testing.T
	identity checkpoint.RuntimeIdentity
	dir      string
	exited   bool
	unproven bool
	stops    int
	captures int
	exits    int
}

func (b *exitedSourceBackend) Inspect(context.Context) (Evidence, error) {
	b.t.Error("source session inspected")
	return Evidence{}, ErrInvalid
}
func (b *exitedSourceBackend) Stop() error {
	b.stops++
	if !b.exited {
		b.t.Error("live source session stopped")
	}
	return nil
}
func (b *exitedSourceBackend) CaptureCheckpoint(_ context.Context, _ string, _ checkpoint.Compatibility) (*checkpointCapture, error) {
	b.captures++
	if b.exited || b.dir == "" {
		b.t.Error("capture of an exited or capture-less source")
		return nil, ErrInvalid
	}
	capture := &checkpointCapture{}
	sizes := []int64{64 << 10, 64 << 10, -1, 4096}
	artifacts := []*checkpoint.Artifact{&capture.Artifacts.Root, &capture.Artifacts.Data, &capture.Artifacts.Memory, &capture.Artifacts.State}
	for i, name := range []string{"root", "data", "memory", "state"} {
		path := filepath.Join(b.dir, name)
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
		if e != nil {
			return nil, e
		}
		if sizes[i] < 0 {
			// Memory is exactly the runtime shape's memory; sparse zeros.
			e = f.Truncate(b.memoryBytes())
		} else {
			buf := make([]byte, sizes[i])
			if _, e = rand.Read(buf); e == nil {
				_, e = f.Write(buf)
			}
		}
		if e == nil {
			_, e = f.Seek(0, io.SeekStart)
		}
		h := sha256.New()
		var n int64
		if e == nil {
			n, e = io.Copy(h, f)
		}
		if e == nil {
			_, e = f.Seek(0, io.SeekStart)
		}
		if e != nil {
			f.Close()
			capture.Close()
			return nil, e
		}
		*artifacts[i] = checkpoint.Artifact{Bytes: n, SHA256: hex.EncodeToString(h.Sum(nil))}
		capture.files[i] = f
	}
	return capture, nil
}
func (b *exitedSourceBackend) memoryBytes() int64 { return retainedSourceShape().MemoryMiB << 20 }
func (b *exitedSourceBackend) CheckpointRuntimeIdentity(context.Context) (checkpoint.RuntimeIdentity, error) {
	if b.exited {
		return checkpoint.RuntimeIdentity{}, ErrRecoveryRequired
	}
	return b.identity, nil
}
func (b *exitedSourceBackend) CheckpointExit(context.Context) (checkpoint.RuntimeIdentity, error) {
	b.exits++
	if b.exited {
		return checkpoint.RuntimeIdentity{}, ErrRecoveryRequired
	}
	b.exited = true
	return b.identity, nil
}
func (b *exitedSourceBackend) checkpointSourceExit() (checkpoint.RuntimeIdentity, bool) {
	if !b.exited || b.unproven {
		return checkpoint.RuntimeIdentity{}, false
	}
	return b.identity, true
}

func retainedSourceShape() runtimeprofile.Shape {
	// The smallest valid shape: the memory artifact is copied in full.
	s := runtimeprofile.Legacy()
	s.VCPUs, s.MemoryMiB, s.OverheadMiB, s.DiskMiB, s.SnapshotMiB = 1, 128, 128, 48, 48
	return s
}

// retainSuspendedSource installs exactly what Suspend leaves in the helper that
// suspended manifest's source (see TestSameProcessSuspendFaultedResumeRetireDispose
// for the real Suspend): the exit-proven source session, the "suspended" status
// for that source start, and the retained workspace lock.
func retainSuspendedSource(t *testing.T, m *PersistentManager, manifest checkpoint.Manifest) *exitedSourceBackend {
	t.Helper()
	s := manifest.Source
	raw, err := readJournalMode(filepath.Join(m.p.Workspace, "persistent-checkpoints", s.SuspendOperationID+".suspended.json"), true)
	var r SuspendResult
	if err != nil || decode(raw, &r) != nil || r.Manifest.SHA256() != manifest.SHA256() {
		t.Fatal("fixture has no suspend receipt for the manifest", err)
	}
	b := &exitedSourceBackend{t: t, identity: r.SourceExit.Runtime, exited: true}
	m.session = b
	m.active = PersistentStatus{State: "suspended", OperationID: s.StartOperationID, CommandSHA256: s.StartCommandSHA256, GuestBootID: s.GuestBootID}
	if m.lock == nil {
		if m.lock, err = persistentProfileLock(m.p); err != nil {
			t.Fatal(err)
		}
		lock := m.lock
		t.Cleanup(func() { lock.Close() })
	}
	return b
}

// retainedSourceRoot is the fleet's filesystem. fleet_capacity
// (fleetHostResourceCapacity) and checkpointSpace both require XFS. With
// AGENTS_CLOUD_G4_XFS_PQUOTA_ROOT (a prjquota XFS, as the G4 tests use) the
// whole fleet Resume runs and the fault is the G4 owner-directory project
// quota. Without it the fleet lives on the package's test parent and the
// fleet-level pre-claim stages are replaced by their exact route alias.
func retainedSourceRoot(t *testing.T) (root string, xfs bool) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("root protected runtime fixture")
	}
	if os.Getenv("AGENTS_CLOUD_G4_XFS_PQUOTA_ROOT") != "" {
		for _, tool := range []string{"xfs_io", "xfs_quota"} {
			if _, e := exec.LookPath(tool); e != nil {
				t.Fatal(tool + " is not on PATH")
			}
		}
		root = filepath.Join(g4Root(t, "AGENTS_CLOUD_G4_XFS_PQUOTA_ROOT"), "retained-source")
		if e := os.Mkdir(root, 0700); e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { os.RemoveAll(root) })
		return root, true
	}
	parent := os.Getenv("AGENTS_CHECKPOINT_TEST_PARENT")
	if parent == "" {
		parent = "/root"
	}
	root, e := os.MkdirTemp(parent, ".retained-source-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	return root, false
}

type retainedSourceChain struct {
	f       *PersistentFleet
	m       *PersistentManager
	b       *exitedSourceBackend
	suspend SuspendCommand
	resume  ResumeCommand
	owner   string
	root    string
	xfs     bool
	observe func(context.Context, Profile) (checkpoint.Compatibility, error)
}

// retainedSourceRunning lays out what the installed helper holds before E.4: a
// PersistentFleet with one fleet machine <workspace>/fleet/<owner> whose
// persistent manager runs the source (lock held, session, status "running").
func retainedSourceRunning(t *testing.T) *retainedSourceChain {
	t.Helper()
	root, xfs := retainedSourceRoot(t)
	ws := filepath.Join(root, "workspace")
	fleetDir := filepath.Join(ws, "fleet")
	if e := os.MkdirAll(fleetDir, 0700); e != nil {
		t.Fatal(e)
	}
	c, _, resume := checkpointCommandFixture()
	if raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		c.Compatibility.HostBootID = strings.TrimSpace(string(raw))
	}
	shape := retainedSourceShape()
	c.Resources = shape
	c.Source.RuntimeProfileSHA256 = shape.SHA256()
	c.IssuedAt = time.Now().UTC().Add(-time.Minute)
	hash := strings.Repeat("b", 64)
	base := Profile{Workspace: ws, Kernel: Artifact{SHA256: hash}, RootFS: Artifact{SHA256: hash}, DataDisk: Artifact{SHA256: hash}, Firecracker: Artifact{SHA256: hash}, Jailer: Artifact{SHA256: hash}}
	owner := c.Source.DiskOwnerOperationID
	limits := FleetLimits{UIDBase: 100000, GIDBase: 100000, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 1 << 20}
	entry := fleetEntry{Version: 1, OperationID: owner, Owner: owner, CommandSHA256: c.Source.StartCommandSHA256, ProfileSHA256: profileHash(base), RuntimeProfile: cloneRuntimeProfile(&shape), RuntimeProfileSHA256: shape.SHA256(), RuntimeUID: limits.UIDBase, RuntimeGID: limits.GIDBase, NetworkMode: "isolated_no_nic"}
	if e := writeExclusive(fleetDir, owner+".json", entry); e != nil {
		t.Fatal(e)
	}
	p := base
	p.RuntimeProfile = cloneRuntimeProfile(entry.RuntimeProfile)
	p.RuntimeProfileSHA256 = entry.RuntimeProfileSHA256
	p.Workspace = filepath.Join(fleetDir, owner)
	p.UID, p.GID = entry.RuntimeUID, entry.RuntimeGID
	p.PersistentNetworkMode = entry.NetworkMode
	p.networkWorkspace = ws
	if e := os.Mkdir(p.Workspace, 0700); e != nil {
		t.Fatal(e)
	}
	c.Source.ProfileSHA256 = profileHash(p)
	if !c.Valid() {
		t.Fatal("invalid suspend fixture")
	}
	captures := filepath.Join(root, "capture-source")
	if e := os.Mkdir(captures, 0700); e != nil {
		t.Fatal(e)
	}
	lock, e := persistentProfileLock(p)
	if e != nil {
		t.Fatal(e)
	}
	b := &exitedSourceBackend{t: t, dir: captures, identity: checkpointRuntimeFixture(c.Source.StartOperationID, c.Source.StartCommandSHA256, c.Compatibility.HostBootID)}
	m := &PersistentManager{ctx: context.Background(), p: p, lock: lock, session: b, active: PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: c.Source.StartOperationID, CommandSHA256: c.Source.StartCommandSHA256, ProfileSHA256: profileHash(p), NetworkMode: "isolated_no_nic", State: "running", GuestBootID: c.Source.GuestBootID}}
	f := &PersistentFleet{ctx: context.Background(), p: base, dir: fleetDir, limits: limits, managers: map[string]*PersistentManager{owner: m}}
	t.Cleanup(func() {
		for _, file := range []*os.File{m.lock, f.runtimeLock, lock} {
			if file != nil {
				file.Close()
			}
		}
	})
	resume.ProfileSHA256 = profileHash(p)
	resume.CurrentCompatibility = c.Compatibility
	return &retainedSourceChain{f: f, m: m, b: b, suspend: c, resume: resume, owner: p.Workspace, root: root, xfs: xfs, observe: func(ctx context.Context, _ Profile) (checkpoint.Compatibility, error) {
		return c.Compatibility, ctx.Err()
	}}
}

// resumeOnce delivers the resume as the helper does. Off XFS, fleet_capacity
// refuses every resume (fleetHostResourceCapacity requires XFS), so the test
// writes the exact route alias the fleet writes before the claim
// (warmResumeRoute) and enters the manager resume the fleet calls.
func (x *retainedSourceChain) resumeOnce(t *testing.T, observe func(context.Context, Profile) (checkpoint.Compatibility, error)) (ResumeResult, error) {
	t.Helper()
	if x.xfs {
		return x.f.resume(context.Background(), x.resume, observe)
	}
	x.f.mu.Lock()
	entries, e := x.f.entries()
	source := entries[x.resume.Manifest.Source.StartOperationID]
	if e == nil {
		if _, exists := entries[x.resume.Identity.OperationID]; !exists {
			e = writeExclusive(x.f.dir, x.resume.Identity.OperationID+".json", warmResumeRoute(source, x.resume))
		}
	}
	x.f.mu.Unlock()
	if e != nil {
		t.Fatal("route alias", e)
	}
	return x.m.resume(context.Background(), x.resume, observe)
}

// The resume fault of G4/F.3: checkpointSpace refuses after the claim and the
// intent. On the G4 prjquota XFS it is the owner-directory project quota;
// elsewhere checkpointSpace refuses the filesystem type. Both are the same
// refusal at the same stage (backend_start, before any copy).
func (x *retainedSourceChain) faultedResume(t *testing.T) error {
	t.Helper()
	clear := func() {}
	if x.xfs {
		id := strconv.Itoa(g4ProjectID)
		need := uint64(x.resume.Manifest.Resources.MemoryMiB+x.resume.Manifest.Resources.DiskMiB+64) << 20
		g4Run(t, "xfs_io", "-c", "chproj "+id, "-c", "chattr +P", x.owner)
		g4Run(t, "xfs_quota", "-x", "-c", "limit -p bhard="+strconv.FormatUint((need>>20)/2, 10)+"m "+id, filepath.Dir(x.root))
		clear = func() {
			exec.Command("xfs_quota", "-x", "-c", "limit -p bsoft=0 bhard=0 "+id, filepath.Dir(x.root)).Run()
			exec.Command("xfs_io", "-c", "chattr -P", "-c", "chproj 0", x.owner).Run()
		}
		t.Cleanup(clear)
	}
	defer clear()
	calls := 0
	_, e := x.resumeOnce(t, func(ctx context.Context, p Profile) (checkpoint.Compatibility, error) {
		calls++
		return x.observe(ctx, p)
	})
	var failure *CheckpointResumeFailure
	if !errors.As(e, &failure) || failure.Stage != "backend_start" || !errors.Is(e, ErrRecoveryRequired) || calls != 2 {
		t.Fatalf("faulted resume: stage %q calls %d: %v (want backend_start, recovery required)", failure.Stage, calls, e)
	}
	if _, err := os.Lstat(filepath.Join(x.owner, "persistent-disks", x.resume.Identity.OperationID)); !os.IsNotExist(err) {
		t.Fatalf("the faulted resume began a copy: %v", err)
	}
	return e
}

// lookupSuspended is #541's runtime lookup through the fleet route the helper
// uses. want true requires the typed answer for exactly this capture; false
// requires recovery required (never another answer).
func (x *retainedSourceChain) lookupSuspended(t *testing.T, stage string, want bool, checkpointID string) {
	t.Helper()
	id := x.suspend.Source.StartOperationID
	got, err := x.f.LookupSuspended(context.Background(), id)
	if !want {
		if !errors.Is(err, ErrRecoveryRequired) {
			t.Fatalf("%s: lookup %+v, %v (want recovery required)", stage, got, err)
		}
		return
	}
	expected := SuspendedRuntime{Version: 1, Scope: "persistent_runtime_suspended", OperationID: id, CommandSHA256: x.suspend.Source.StartCommandSHA256, SuspendOperationID: x.suspend.Source.SuspendOperationID, CheckpointID: checkpointID}
	if err != nil || got != expected {
		t.Fatalf("%s: lookup %+v, %v (want the typed suspended answer)", stage, got, err)
	}
}

// TestSameProcessSuspendFaultedResumeRetireDispose is the M5 W3c sequence in
// one helper process: one long-lived fleet and manager run the real Suspend
// (E.4), the real fleet Resume claimed and refused at backend_start by the G4
// space fault (F.3), then retirement lookup, preparation and execution (F.4,
// version 1 policy) and the disposal of the retired attempt (F.5). On REV_S
// 188b31a0 preparation refuses at fleet_activity because Suspend leaves the
// exited source session in m.session.
func TestSameProcessSuspendFaultedResumeRetireDispose(t *testing.T) {
	x := retainedSourceRunning(t)
	ctx := context.Background()
	suspended, err := x.m.suspend(ctx, x.suspend, x.observe)
	if err != nil || !suspended.ValidFor(x.suspend) {
		t.Fatal("suspend", err)
	}
	// What Suspend leaves in the helper that suspended.
	if x.m.session != x.b || x.m.active.State != "suspended" || x.m.lock == nil || x.b.captures != 1 || x.b.exits != 1 || x.b.stops != 0 {
		t.Fatalf("after suspend: session retained %v, state %q, captures %d, exits %d, stops %d", x.m.session == x.b, x.m.active.State, x.b.captures, x.b.exits, x.b.stops)
	}
	// #541: the retained session is exactly the suspended source (state
	// "suspended", same operation and command hash), so the typed answer.
	x.lookupSuspended(t, "after suspend, session retained", true, x.suspend.CheckpointID)
	x.resume.Manifest = suspended.Manifest
	x.resume.ManifestSHA256 = suspended.Manifest.SHA256()
	x.resume.IssuedAt = time.Now().UTC()
	if !x.resume.Valid() {
		t.Fatal("invalid resume")
	}
	x.faultedResume(t)
	if x.m.session != x.b || x.m.active.State != "suspended" {
		t.Fatal("the faulted resume replaced the retained source session")
	}
	// The capture is now claimed by a resume: recovery required (#541), with or
	// without the retained session.
	x.lookupSuspended(t, "after the claimed faulted resume", false, "")
	// Later redeliveries of the same resume stop at the claim, as on lab02.
	_, err = x.resumeOnce(t, x.observe)
	var failure *CheckpointResumeFailure
	if !errors.As(err, &failure) || failure.Stage != "manager_claim" {
		t.Fatalf("redelivered resume: %v (want manager_claim)", err)
	}
	store, err := checkpoint.OpenReader(filepath.Join(x.owner, "checkpoint-artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := store.Ownership(ctx, x.resume.Manifest.CheckpointID, x.resume.ManifestSHA256)
	store.Close()
	if err != nil || claimed.Phase != "resume_claimed" || claimed.Revision != 2 || claimed.Runtime != nil {
		t.Fatalf("ownership after F.3: %+v %v", claimed, err)
	}

	// F.4 (version 1 policy).
	helperDir := filepath.Join(x.root, "helper")
	if err = os.Mkdir(helperDir, 0700); err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(helperDir, "historical-node-agent")
	helperBytes := []byte("audited fixture helper")
	if err = os.WriteFile(helper, helperBytes, 0700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(helperBytes)
	r, _ := retirementFixture(x.resume, *claimed.SourceExit)
	r.ExpectedOwnership = claimed
	r.IssuedAt = time.Now().UTC()
	r.HistoricalHelperSHA256 = hex.EncodeToString(sum[:])
	if err = x.f.ConfigureCheckpointResumeRetirementPolicy(CheckpointResumeRetirementPolicy{Version: 1, Contract: "prepare-ownership-before-start-v1", HistoricalHelperPath: helper, HistoricalHelperSHA256: r.HistoricalHelperSHA256, HistoricalProvenanceSHA256: r.HistoricalProvenanceSHA256}); err != nil {
		t.Fatal(err)
	}
	if _, found, err := x.f.LookupCheckpointResumeRetirement(ctx, r); err != nil || found {
		t.Fatalf("lookup: found=%v err=%v", found, err)
	}
	now := time.Now().UTC()
	q := CheckpointResumeRetirementPreparationRequest{Version: 1, Command: r, IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
	preparation, err := x.f.prepareCheckpointResumeRetirement(ctx, q, func(CheckpointResumeRetirementPolicy) bool { return true }, x.observe)
	if err != nil {
		t.Fatal("retirement preparation after a same-process suspend: ", err)
	}
	if x.m.session != x.b || x.b.stops != 0 {
		t.Fatal("preparation changed the retained source session")
	}
	// While the preparation holds the manager, the fleet activity gate answers
	// busy (it never blocks on the manager lock or answers another state).
	if _, err := x.f.LookupSuspended(ctx, x.suspend.Source.StartOperationID); !errors.Is(err, ErrBusy) {
		t.Fatalf("lookup during the held preparation: %v (want busy)", err)
	}
	retired, err := x.f.RetireCheckpointResume(ctx, CheckpointResumeRetirementExecution{Command: r, Preparation: preparation})
	if err != nil || !retired.ValidFor(r) {
		t.Fatal("retire", err)
	}
	// Retirement dropped the exited source session as cleanup does: the
	// manager now holds what a restarted helper holds.
	if x.m.session != nil || x.b.stops != 1 || x.m.lock == nil || x.m.active.State != "suspended" || x.m.active.OperationID != x.suspend.Source.StartOperationID {
		t.Fatalf("after retirement: session %v, stops %d, lock %v, active %+v", x.m.session, x.b.stops, x.m.lock != nil, x.m.active)
	}
	if replay, found, err := x.f.LookupCheckpointResumeRetirement(ctx, r); err != nil || !found || replay.SHA256() != retired.SHA256() {
		t.Fatal("durable retirement", err)
	}
	// The retirement released the claim and dropped the session: the source is
	// the current unclaimed suspended capture again.
	x.lookupSuspended(t, "after retirement, session dropped", true, x.suspend.CheckpointID)

	// F.5.
	disposal := CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("8", 32), Retirement: retired, IssuedAt: time.Now().UTC()}
	now = time.Now().UTC()
	dp, err := x.f.PrepareCheckpointResumeDisposal(ctx, CheckpointResumeDisposalPreparationRequest{Version: 1, Command: disposal, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
	if err != nil {
		t.Fatal("disposal prepare", err)
	}
	dr, err := x.f.DisposeCheckpointResume(ctx, CheckpointResumeDisposalExecution{Command: disposal, Preparation: dp})
	if err != nil || !dr.ValidFor(disposal) {
		t.Fatal("disposal", err)
	}
	if x.b.stops != 1 {
		t.Fatal("disposal touched the dropped source session")
	}
	x.lookupSuspended(t, "after disposal", true, x.suspend.CheckpointID)
	// The checkpoint is resumable again on this helper.
	store, err = checkpoint.OpenReader(filepath.Join(x.owner, "checkpoint-artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	owner, err := store.Ownership(ctx, x.resume.Manifest.CheckpointID, x.resume.ManifestSHA256)
	store.Close()
	if err != nil || owner.Phase != "resume_retryable" || len(owner.RetiredAttempts) != 1 {
		t.Fatalf("ownership after F.5: %+v %v", owner, err)
	}
	// Helper shutdown still closes this lineage without recovery.
	x.m.mu.Lock()
	handled, err := x.m.stopCheckpointLocked()
	x.m.mu.Unlock()
	if !handled || err != nil {
		t.Fatalf("shutdown after F.5: handled %v: %v", handled, err)
	}
	t.Logf("xfs quota fault %v: suspend kept the exited source session; resume refused at backend_start after the claim; retirement (v1) and disposal completed on the same helper", x.xfs)
}

// The same retained source state under the version 2 (current qualified
// helper) policy, on the signed-provenance fixture: lookup, preparation,
// execution and disposal on one fleet.
func TestRetainedSourceSessionCurrentPolicyRetireDispose(t *testing.T) {
	f, c, a := currentRetirementFixture(t)
	ctx := context.Background()
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	b := retainSuspendedSource(t, m, c.Resume.Manifest)
	if _, found, err := f.LookupCheckpointResumeRetirement(ctx, c); err != nil || found {
		t.Fatalf("lookup: found=%v err=%v", found, err)
	}
	execution, err := prepareCurrentFixture(t, f, c, a)
	if err != nil {
		t.Fatal("v2 preparation with the retained source session: ", err)
	}
	result, err := f.RetireCheckpointResume(ctx, execution)
	if err != nil || !result.ValidFor(c) {
		t.Fatal("retire", err)
	}
	if m.session != nil || b.stops != 1 {
		t.Fatalf("after retirement: session %v, stops %d", m.session, b.stops)
	}
	disposal := CheckpointResumeDisposalCommand{Version: 1, OperationID: strings.Repeat("8", 32), Retirement: result, IssuedAt: time.Now().UTC()}
	now := time.Now().UTC()
	dp, err := f.PrepareCheckpointResumeDisposal(ctx, CheckpointResumeDisposalPreparationRequest{Version: 1, Command: disposal, IssuedAt: now, ExpiresAt: now.Add(time.Minute)})
	if err != nil {
		t.Fatal("disposal prepare", err)
	}
	if dr, err := f.DisposeCheckpointResume(ctx, CheckpointResumeDisposalExecution{Command: disposal, Preparation: dp}); err != nil || !dr.ValidFor(disposal) {
		t.Fatal("disposal", err)
	}
}

// Transition preparation (I.3) in the helper that suspended the source accepts
// the exit-proven source session and nothing else.
func TestTransitionPreparationRetainedSourceSession(t *testing.T) {
	for _, kind := range []string{"exited", "unproven", "foreign_runtime", "running", "running_status"} {
		t.Run(kind, func(t *testing.T) {
			f, c, public, observe := transitionProtectedPreparationFixture(t)
			m := f.managers[c.Manifest.Source.DiskOwnerOperationID]
			b := retainSuspendedSource(t, m, c.Manifest)
			switch kind {
			case "unproven":
				b.unproven = true
			case "foreign_runtime":
				b.identity.PID++
			case "running":
				b.exited = false
				m.active.State = "running"
			case "running_status":
				// Exit proven, but the manager does not hold the source suspended.
				m.active.State = "running"
			}
			now := time.Now().UTC()
			q := TransitionResumePreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			ctx, cancel := context.WithCancel(context.WithValue(context.Background(), resourceEnvelopeKey{}, resourceEnvelopeConfig{}))
			defer cancel()
			preparation, err := f.prepareTransitionResumeObserved(ctx, q, public, observe)
			if kind == "exited" {
				if err != nil || !preparation.ValidFor(q) {
					t.Fatal("transition preparation with the retained source session: ", err)
				}
				// Preparation does not consume the session; execution does.
				if m.session != b || b.stops != 0 {
					t.Fatal("preparation changed the retained source session")
				}
				return
			}
			if !errors.Is(err, ErrRecoveryRequired) {
				t.Fatalf("preparation with a %s session: %v", kind, err)
			}
			if m.session != b || b.stops != 0 || len(f.transitionResumeSessions) != 0 {
				t.Fatal("refused preparation changed state")
			}
		})
	}
}

// Retirement preparation refuses every session that is not this checkpoint's
// exit-proven source session.
func TestRetirementPrepareRefusesLiveForeignOrUnprovenSession(t *testing.T) {
	for _, kind := range []string{"running", "alive", "foreign_start", "foreign_runtime", "foreign_command", "foreign_boot", "foreign_checkpoint", "no_exit_contract"} {
		t.Run(kind, func(t *testing.T) {
			f, c := claimedRetirementFleetFixture(t)
			m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
			b := retainSuspendedSource(t, m, c.Resume.Manifest)
			var session persistentBackend = b
			switch kind {
			case "running":
				// A live machine: running status, process not exited.
				b.exited = false
				m.active.State = "running"
			case "alive":
				// Suspended status, but the session proves no exit.
				b.unproven = true
			case "foreign_start":
				m.active.OperationID = strings.Repeat("e", 32)
			case "foreign_runtime":
				b.identity.StartTicks++
			case "foreign_command":
				m.active.CommandSHA256 = strings.Repeat("e", 64)
			case "foreign_boot":
				m.active.GuestBootID = "01234567-89ab-cdef-0123-456789abcdea"
			case "foreign_checkpoint":
				// The exit proof of another source start.
				b.identity.OperationID = strings.Repeat("e", 32)
				m.active.OperationID = b.identity.OperationID
			case "no_exit_contract":
				session = &checkpointFenceBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}}
			}
			m.session = session
			active := m.active
			now := time.Now().UTC()
			q := CheckpointResumeRetirementPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(2 * time.Minute)}
			_, err := f.prepareCheckpointResumeRetirement(context.Background(), q, func(CheckpointResumeRetirementPolicy) bool { return true }, func(context.Context, Profile) (checkpoint.Compatibility, error) {
				return c.Resume.CurrentCompatibility, nil
			})
			if !errors.Is(err, ErrRecoveryRequired) || !strings.Contains(err.Error(), "fleet_activity") {
				t.Fatalf("preparation with a %s session: %v (want fleet_activity, recovery required)", kind, err)
			}
			if m.session != session || m.active.State != active.State || m.active.OperationID != active.OperationID || b.stops != 0 || len(f.resumeRetirementSessions) != 0 {
				t.Fatal("refused preparation changed state")
			}
		})
	}
}

// The executors' release is itself bound: it drops only the exit-proven source
// session of this checkpoint and never stops any other session.
func TestReleaseRetainedSourceRefusesOtherSessions(t *testing.T) {
	f, c := claimedRetirementFleetFixture(t)
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	b := retainSuspendedSource(t, m, c.Resume.Manifest)
	b.unproven = true
	if err := m.releaseRetainedExitedSourceLocked(c.Resume.Manifest, c.Resume.ManifestSHA256); !errors.Is(err, ErrRecoveryRequired) || m.session != b || b.stops != 0 {
		t.Fatalf("unproven session released: %v", err)
	}
	b.unproven = false
	if err := m.releaseRetainedExitedSourceLocked(c.Resume.Manifest, c.Resume.ManifestSHA256); err != nil || m.session != nil || b.stops != 1 {
		t.Fatalf("exit-proven session not released: %v", err)
	}
	if err := m.releaseRetainedExitedSourceLocked(c.Resume.Manifest, c.Resume.ManifestSHA256); err != nil || b.stops != 1 {
		t.Fatalf("release without a session: %v", err)
	}
}

// The predicate binds the caller's manifest and digest to each other and to
// the suspend receipt: a manifest that differs from the receipt's (even with
// its own matching digest), or a digest that is not the manifest's, is not
// this checkpoint's source.
func TestRetainedSourceRequiresTheReceiptManifest(t *testing.T) {
	f, c := claimedRetirementFleetFixture(t)
	m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
	retainSuspendedSource(t, m, c.Resume.Manifest)
	if !m.retainedExitedSourceLocked(c.Resume.Manifest, c.Resume.ManifestSHA256) {
		t.Fatal("exact retained source refused")
	}
	other := c.Resume.Manifest
	other.CreatedAt = other.CreatedAt.Add(time.Second)
	if m.retainedExitedSourceLocked(other, other.SHA256()) {
		t.Fatal("manifest other than the receipt's accepted")
	}
	if m.retainedExitedSourceLocked(other, c.Resume.ManifestSHA256) {
		t.Fatal("digest that is not the manifest's accepted")
	}
}

// The never-launched transition terminal accepts only the same exit-proven
// source session; a live, unproven or foreign session is still fleet activity.
func TestTransitionNeverPrepareRefusesLiveForeignOrUnprovenSession(t *testing.T) {
	for _, kind := range []string{"exited", "running", "alive", "foreign_start", "foreign_runtime", "no_exit_contract"} {
		t.Run(kind, func(t *testing.T) {
			f, c := transitionNeverFixture(t)
			m := f.managers[c.Resume.Manifest.Source.DiskOwnerOperationID]
			b := retainSuspendedSource(t, m, c.Resume.Manifest)
			var session persistentBackend = b
			switch kind {
			case "running":
				b.exited = false
				m.active.State = "running"
			case "alive":
				b.unproven = true
			case "foreign_start":
				m.active.OperationID = strings.Repeat("e", 32)
			case "foreign_runtime":
				b.identity.StartTicks++
			case "no_exit_contract":
				session = &checkpointFenceBackend{forbiddenCheckpointBackend: forbiddenCheckpointBackend{t: t}}
			}
			m.session = session
			active := m.active
			now := time.Now().UTC()
			q := TransitionTerminalPreparationRequest{Version: 1, Command: c, IssuedAt: now, ExpiresAt: now.Add(time.Minute)}
			p, err := f.prepareTransitionNeverTerminal(context.Background(), q, hjTerminalAudit(f, c), func(context.Context, Profile) (checkpoint.Compatibility, error) {
				return c.Resume.CurrentCompatibility, nil
			})
			if kind == "exited" {
				if err != nil {
					t.Fatal("exit-proven source session refused", err)
				}
				// Preparation does not consume the session; execution drops it.
				if m.session != session || b.stops != 0 {
					t.Fatal("preparation consumed the retained session")
				}
				if _, err = f.executeTransitionNeverTerminal(context.Background(), TransitionTerminalExecution{Command: c, Preparation: p}, nil); err != nil || m.session != nil || b.stops != 1 {
					t.Fatal("never-launched terminal did not drop the retained session", err, b.stops)
				}
				return
			}
			if !errors.Is(err, ErrRecoveryRequired) || !strings.Contains(err.Error(), "fleet_activity") {
				t.Fatalf("preparation with a %s session: %v (want fleet_activity, recovery required)", kind, err)
			}
			if m.session != session || m.active.State != active.State || m.active.OperationID != active.OperationID || b.stops != 0 {
				t.Fatal("refused preparation changed state")
			}
		})
	}
}
