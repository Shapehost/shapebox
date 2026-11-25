package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"
)

type checkpointColdPrepared struct {
	Version       int                 `json:"version"`
	CommandSHA256 string              `json:"command_sha256"`
	ProfileSHA256 string              `json:"profile_sha256"`
	Disks         checkpointColdDisks `json:"disks"`
}

func readColdResult(p Profile, c CheckpointColdRecoveryCommand) (CheckpointColdRecoveryResult, bool, error) {
	var out CheckpointColdRecoveryResult
	raw, e := readCheckpointCleanupFile(filepath.Join(p.Workspace, "checkpoint-cold-recovery", "completed.json"))
	if os.IsNotExist(e) {
		return out, false, nil
	}
	if e != nil {
		return out, false, e
	}
	if decode(raw, &out) != nil || !out.ValidFor(c) || out.Status.ProfileSHA256 != profileHash(p) {
		return CheckpointColdRecoveryResult{}, false, ErrRecoveryRequired
	}
	var intent CheckpointColdRecoveryCommand
	raw, e = readCheckpointCleanupFile(filepath.Join(p.Workspace, "checkpoint-cold-recovery", "intent.json"))
	if e != nil || decode(raw, &intent) != nil || intent.SHA256() != c.SHA256() {
		return CheckpointColdRecoveryResult{}, false, ErrRecoveryRequired
	}
	if e = verifyColdPreparedMetadata(p.Workspace, c, out.Status.ProfileSHA256); e != nil {
		return CheckpointColdRecoveryResult{}, false, e
	}
	var started PersistentStatus
	if e = execRead(filepath.Join(p.Workspace, "persistent", c.Identity.OperationID+".started.json"), &started); e != nil || snapshotHash(started) != snapshotHash(out.Status) {
		return CheckpointColdRecoveryResult{}, false, ErrRecoveryRequired
	}
	return out, true, nil
}

func (m *PersistentManager) coldRecoverCheckpoint(ctx context.Context, c CheckpointColdRecoveryCommand, sourceRoot string) (CheckpointColdRecoveryResult, error) {
	out, e := m.coldRecoverCheckpointReceipt(ctx, c, sourceRoot, nil)
	return out.Result, e
}
func (m *PersistentManager) coldRecoverCheckpointReceipt(ctx context.Context, c CheckpointColdRecoveryCommand, sourceRoot string, hook func(string) error) (ExecutedReceipt[CheckpointColdRecoveryResult], error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z ExecutedReceipt[CheckpointColdRecoveryResult]
	if !c.Valid() || m.closed || m.session != nil || ctx.Err() != nil || (m.ctx != nil && m.ctx.Err() != nil) {
		return z, ErrRecoveryRequired
	}
	lock, e := persistentProfileLock(m.p)
	if e != nil {
		return z, e
	}
	m.lock = lock
	keep := false
	defer func() {
		if !keep {
			m.releaseLock()
		}
	}()
	if old, ok, e := readColdResult(m.p, c); e != nil {
		return z, e
	} else if ok {
		return replayedReceipt(old), nil
	}
	dir := filepath.Join(m.p.Workspace, "checkpoint-cold-recovery")
	if _, e = os.Lstat(dir); !os.IsNotExist(e) {
		return z, ErrRecoveryRequired
	}
	if e = validateProfile(ctx, m.p); e != nil {
		return z, e
	}
	if e = persistentAdmission(m.p, 0); e != nil {
		return z, e
	}
	current, e := CurrentCheckpointCompatibility(ctx, m.p)
	if e != nil {
		return z, e
	}
	expected := c.Abort.Command.Resume.Manifest.Compatibility
	if !ColdCompatibilityMatches(expected, current) {
		return z, ErrProfileConflict
	}

	if e = ctx.Err(); e != nil {
		return z, e
	}
	dir, e = checkpointDirectory(m.p.Workspace, "checkpoint-cold-recovery")
	if e != nil {
		return z, e
	}
	if e = writeExclusive(dir, "intent.json", c); e != nil {
		return z, e
	}
	disks, e := prepareCheckpointColdDisks(ctx, m.p, c, sourceRoot)
	if e != nil {
		return z, e
	}
	prepared := checkpointColdPrepared{Version: 1, CommandSHA256: c.SHA256(), ProfileSHA256: profileHash(m.p), Disks: disks}
	if e = writeExclusive(dir, "prepared.json", prepared); e != nil {
		return z, e
	}
	if e = verifyCheckpointColdDisks(ctx, m.p, c, disks); e != nil {
		return z, e
	}
	if e = ctx.Err(); e != nil {
		return z, e
	}
	if e = writeExclusive(dir, "launch.json", prepared); e != nil {
		return z, e
	}
	persistent, e := checkpointDirectory(m.p.Workspace, "persistent")
	if e != nil {
		return z, e
	}
	status := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", OperationID: c.Identity.OperationID, CommandSHA256: c.SHA256(), ProfileSHA256: profileHash(m.p), RuntimeProfile: cloneRuntimeProfile(m.p.RuntimeProfile), RuntimeProfileSHA256: m.p.RuntimeProfileSHA256, NetworkMode: persistentNetworkMode(m.p), State: "starting", StartedAt: time.Now().UTC()}
	if e = writeExclusive(persistent, c.Identity.OperationID+".intent.json", status); e != nil {
		return z, e
	}
	session, e := startContainedPreparedPersistentSession(ctx, m.p, c.Identity.OperationID, c.SHA256())
	if session != nil {
		m.session = session
		m.active = status
		keep = true
	}
	if e != nil {
		return z, e
	}
	evidence, e := session.Inspect(ctx)
	if e != nil {
		return z, e
	}
	backend, ok := session.(persistentCheckpointBackend)
	if !ok {
		return z, ErrRecoveryRequired
	}
	runtime, e := backend.CheckpointRuntimeIdentity(ctx)
	if e != nil {
		return z, e
	}
	status.State = "running"
	status.GuestBootID = evidence.GuestBootID
	status.Evidence = evidence
	m.active = status
	if e = receiptHook(hook, "before_completion_time"); e != nil {
		return z, e
	}
	// CKP-18: the deadline is decided once, against the completion stamp,
	// before the durable receipt; no context check follows the stamp.
	completed, e := receiptCompletionTime(ctx, time.Time{})
	if e != nil {
		return z, e
	}
	r := CheckpointColdRecoveryResult{Version: 1, Command: c, Status: status, Runtime: runtime, CurrentCompatibility: current, CompletedAt: completed, ProcessStateLost: true}
	if !r.ValidFor(c) {
		return z, ErrRecoveryRequired
	}
	if e = receiptHook(hook, "completion_stamped"); e != nil {
		return z, e
	}
	if e = writeExclusive(persistent, c.Identity.OperationID+".started.json", status); e != nil {
		return z, e
	}
	if e = writeExclusive(dir, "completed.json", r); e != nil {
		return z, e
	}
	return freshReceipt(r), nil
}

func (f *PersistentFleet) ColdRecoverCheckpoint(ctx context.Context, c CheckpointColdRecoveryCommand) (CheckpointColdRecoveryResult, error) {
	out, e := f.coldRecoverCheckpointReceipt(ctx, c, nil)
	return out.Result, e
}

// ColdRecoverCheckpointReceipt is ColdRecoverCheckpoint with its replay
// marker (CKP-100).
func (f *PersistentFleet) ColdRecoverCheckpointReceipt(ctx context.Context, c CheckpointColdRecoveryCommand) (ExecutedReceipt[CheckpointColdRecoveryResult], error) {
	return f.coldRecoverCheckpointReceipt(ctx, c, nil)
}
func (f *PersistentFleet) coldRecoverCheckpointReceipt(ctx context.Context, c CheckpointColdRecoveryCommand, hook func(string) error) (ExecutedReceipt[CheckpointColdRecoveryResult], error) {
	var z ExecutedReceipt[CheckpointColdRecoveryResult]
	if !c.Valid() {
		return z, ErrInvalid
	}
	work, cancel := context.WithCancel(ctx)
	defer cancel()
	if f.ctx != nil {
		stop := context.AfterFunc(f.ctx, cancel)
		defer stop()
	}
	ctx = work
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || ctx.Err() != nil {
		return z, ErrRecoveryRequired
	}
	entries, e := f.entries()
	if e != nil {
		return z, e
	}
	id := c.Identity.OperationID
	// The source fence wins even if this attempt never allocated a target alias.
	sourceFence := filepath.Join(f.dir, c.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-checkpoints", id+".cold-disposal-intent.json")
	if _, err := os.Lstat(sourceFence); !os.IsNotExist(err) {
		return z, ErrRecoveryRequired
	}
	recoveryFence := filepath.Join(f.dir, c.Abort.Command.Resume.Manifest.Source.DiskOwnerOperationID, "persistent-checkpoints", id+".cold-launch-recovery-intent.json")
	if _, err := os.Lstat(recoveryFence); !os.IsNotExist(err) {
		return z, ErrRecoveryRequired
	}
	if entry, exists := entries[id]; exists {
		if entry.Owner != id || entry.CommandSHA256 != c.SHA256() {
			return z, ErrProfileConflict
		}
		m, e := f.manager(entry)
		if e != nil {
			return z, e
		}
		old, found, e := readColdResult(m.p, c)
		if e != nil {
			return z, e
		}
		if found {
			if e = f.ensureColdSourceReceipt(ctx, c, old, true); e != nil {
				return z, e
			}
			// CKP-100: nothing launched in this call; the receipt is this
			// helper's own durable result for the same command.
			return replayedReceipt(old), nil
		}
		return z, ErrRecoveryRequired
	}
	source := c.Abort.Command.Resume.Manifest.Source
	if source.KernelSHA256 != f.p.Kernel.SHA256 || source.InitrdSHA256 != profileInitrdHash(f.p) || source.RootFSSHA256 != f.p.RootFS.SHA256 || source.DataDiskSHA256 != f.p.DataDisk.SHA256 || source.FirecrackerSHA256 != f.p.Firecracker.SHA256 || source.JailerSHA256 != f.p.Jailer.SHA256 {
		return z, ErrProfileConflict
	}
	old, entry, e := f.checkpointSourceLocked(source.StartOperationID, source.StartCommandSHA256, source.DiskOwnerOperationID)
	if e != nil {
		return z, e
	}
	if f.checkpointActivities[entry.Owner] != nil {
		return z, ErrBusy
	}
	old.mu.Lock()
	defer old.mu.Unlock()
	if old.lock == nil {
		old.lock, e = persistentProfileLock(old.p)
		if e != nil {
			return z, e
		}
	}
	graph, e := readCheckpointProjection(ctx, old.p)
	if e != nil {
		return z, e
	}
	abort, ok := graph.aborted[c.Abort.Command.Resume.Identity.OperationID]
	if !ok || snapshotHash(abort) != snapshotHash(c.Abort) || graph.active {
		return z, ErrRecoveryRequired
	}
	if _, e = checkpointPreclaimProof(ctx, old.p, c.Abort.Command.Resume, graph, c.Abort.Command.Refusal.Integrity); e != nil {
		return z, e
	}
	if len(graph.coldClaims) != 0 {
		return z, ErrRecoveryRequired
	}
	if !f.p.supportsRuntimeProfile(&c.Abort.Command.Resume.Manifest.Resources) {
		return z, ErrProfileConflict
	}
	uid := f.limits.UIDBase
	for _, v := range entries {
		if v.RuntimeUID >= uid {
			uid = v.RuntimeUID + 1
		}
	}
	if uid >= f.limits.UIDBase+1024 {
		return z, ErrRecoveryRequired
	}
	shape := c.Abort.Command.Resume.Manifest.Resources
	v := fleetEntry{Version: 1, OperationID: id, Owner: id, CommandSHA256: c.SHA256(), ProfileSHA256: profileHash(f.p), RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), RuntimeUID: uid, RuntimeGID: f.limits.GIDBase + (uid - f.limits.UIDBase), NetworkMode: source.NetworkMode}
	if e = f.admission(entries, id, true, &shape); e != nil {
		return z, e
	}
	// W4 (docs/fleet-route-retention.md §3.3, §7): a retired id is never a
	// new owner, and a new launch stays inside the root history budget.
	// Both are checked before the source's durable cold claim.
	if e = f.refuseRetiredRouteReuse(entries, id); e != nil {
		return z, e
	}
	if e = f.rootHistoryAdmission(); e != nil {
		return z, e
	}
	if e = f.acquireRuntime(); e != nil {
		return z, e
	}
	if e = ctx.Err(); e != nil {
		return z, e
	}
	// Both owners remain charged. The source claim permanently prevents a
	// second cold successor, including after an interrupted target allocation.
	if e = writeExclusive(filepath.Join(old.p.Workspace, "persistent-checkpoints"), c.Abort.Command.Resume.Identity.OperationID+".cold-claim.json", c); e != nil {
		return z, e
	}
	if e = writeExclusive(f.dir, id+".json", v); e != nil {
		return z, e
	}
	m, e := f.manager(v)
	if e != nil {
		return z, e
	}
	result, e := m.coldRecoverCheckpointReceipt(ctx, c, filepath.Join(old.p.Workspace, "checkpoint-artifacts"), hook)
	if e != nil {
		return z, e
	}
	if e = writeExclusive(filepath.Join(old.p.Workspace, "persistent-checkpoints"), c.Abort.Command.Resume.Identity.OperationID+".cold-completed.json", result.Result); e != nil {
		return z, e
	}
	if e = receiptHook(hook, "receipt_published"); e != nil {
		return z, e
	}
	return result, nil
}
func (f *PersistentFleet) LookupCheckpointColdRecovery(ctx context.Context, c CheckpointColdRecoveryCommand) (CheckpointColdRecoveryResult, bool, error) {
	var z CheckpointColdRecoveryResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, false, e
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	entries, e := f.entries()
	if e != nil {
		return z, false, e
	}
	v, ok := entries[c.Identity.OperationID]
	if !ok {
		return z, false, nil
	}
	if v.Owner != c.Identity.OperationID || v.CommandSHA256 != c.SHA256() {
		return z, false, ErrProfileConflict
	}
	m, e := f.manager(v)
	if e != nil {
		return z, false, e
	}
	result, found, e := readColdResult(m.p, c)
	if e != nil || !found {
		return result, found, e
	}
	if e = f.ensureColdSourceReceipt(ctx, c, result, false); e != nil {
		if errors.Is(e, ErrNotFound) {
			return z, false, nil
		}
		return z, false, e
	}
	return result, true, nil
}

// Both workspace receipts are required before reporting success. A lost source
// publication is repaired only by the signed mutation, never by Lookup.
func (f *PersistentFleet) ensureColdSourceReceipt(ctx context.Context, c CheckpointColdRecoveryCommand, r CheckpointColdRecoveryResult, write bool) error {
	source := c.Abort.Command.Resume.Manifest.Source
	m, _, e := f.checkpointSourceLocked(source.StartOperationID, source.StartCommandSHA256, source.DiskOwnerOperationID)
	if e != nil {
		return e
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lock == nil {
		m.lock, e = persistentProfileLock(m.p)
		if e != nil {
			return e
		}
	}
	g, e := readCheckpointProjection(ctx, m.p)
	if e != nil {
		return e
	}
	id := c.Abort.Command.Resume.Identity.OperationID
	if g.coldClaims[id].SHA256() != c.SHA256() {
		return ErrRecoveryRequired
	}
	if old, ok := g.coldCompleted[id]; ok {
		if snapshotHash(old) != snapshotHash(r) {
			return ErrRecoveryRequired
		}
		return nil
	}
	if !write {
		return ErrNotFound
	}
	if e = ctx.Err(); e != nil {
		return e
	}
	return writeExclusive(filepath.Join(m.p.Workspace, "persistent-checkpoints"), id+".cold-completed.json", r)
}
