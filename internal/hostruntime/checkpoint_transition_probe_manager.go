package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"time"
)

// ProbeCheckpointTransitionRecovery observes exact retained v3 ownership without
// publishing terminal state or exposing a helper endpoint.
func (f *PersistentFleet) ProbeCheckpointTransitionRecovery(ctx context.Context, q CheckpointTransitionProbe) (CheckpointTransitionProbeResult, error) {
	var zero CheckpointTransitionProbeResult
	if !q.ValidAt(time.Now().UTC()) {
		return zero, ErrInvalid
	}
	ctx, cancel := context.WithDeadline(ctx, q.ExpiresAt)
	defer cancel()
	c := q.Ownership.Resume
	f.mu.Lock()
	entries, err := f.entries()
	if err != nil {
		f.mu.Unlock()
		return zero, err
	}
	entry, ok := entries[c.OperationID]
	if !ok || entry.CommandSHA256 != c.CommandSHA256 || entry.Owner != q.Manifest.Source.DiskOwnerOperationID {
		f.mu.Unlock()
		return zero, ErrProfileConflict
	}
	m := f.managers[entry.Owner]
	if m == nil {
		// Do not use manager(): it creates directories and starts journal sweepers.
		p := f.p
		p.RuntimeProfile = cloneRuntimeProfile(entry.RuntimeProfile)
		p.RuntimeProfileSHA256 = entry.RuntimeProfileSHA256
		p.Workspace = filepath.Join(f.dir, entry.Owner)
		p.UID = entry.RuntimeUID
		p.GID = entry.RuntimeGID
		p.PersistentNetworkMode = entry.NetworkMode
		p.networkWorkspace = f.p.Workspace
		m = &PersistentManager{ctx: f.ctx, p: p}
	}
	call, done, err := f.beginRecoveryObservationLocked(ctx, entry.Owner)
	f.mu.Unlock()
	if err != nil {
		return zero, err
	}
	defer done()
	return m.probeCheckpointTransitionRecovery(call, q, checkpointTransitionProbeResources(q.Manifest))
}

func (m *PersistentManager) probeCheckpointTransitionRecovery(ctx context.Context, q CheckpointTransitionProbe, validate persistentRecoveryProof) (CheckpointTransitionProbeResult, error) {
	var zero CheckpointTransitionProbeResult
	// Caller cancellation alone is insufficient: enforce the signed observation
	// window during slow backing and process inspection as well as at publication.
	ctx, cancel := context.WithDeadline(ctx, q.ExpiresAt)
	defer cancel()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.session != nil || !q.ValidAt(time.Now().UTC()) || ctx.Err() != nil {
		return zero, ErrRecoveryRequired
	}
	// Directory flock acquisition changes no filesystem object. Release a borrowed
	// observation lock when finished; normal cleanup acquires its own lock again.
	if m.lock == nil {
		lock, err := persistentLock(m.p.Workspace)
		if err != nil {
			return zero, err
		}
		m.lock = lock
		defer func() { m.lock.Close(); m.lock = nil }()
	}
	graph, err := readCheckpointAccountingProjection(ctx, m.p)
	if err != nil {
		return zero, err
	}
	return validateCheckpointTransitionProbe(ctx, m.p, q, graph, validate)
}

func validateCheckpointTransitionProbe(ctx context.Context, p Profile, q CheckpointTransitionProbe, g checkpointProjection, validate persistentRecoveryProof) (CheckpointTransitionProbeResult, error) {
	var zero CheckpointTransitionProbeResult
	if !q.ValidAt(time.Now().UTC()) || ctx.Err() != nil || !g.active || len(g.transitionOwners) != 1 {
		return zero, ErrRecoveryRequired
	}
	o, ok := g.transitionOwners[q.Manifest.Source.SuspendOperationID]
	if !ok || o.SHA256() != q.Ownership.SHA256() {
		return zero, ErrRecoveryRequired
	}
	for _, old := range g.owners {
		if old.Resume != nil && old.ResumeExit == nil {
			return zero, ErrRecoveryRequired
		}
	}
	id := o.Resume.OperationID
	for _, family := range []string{"checkpoint-deletions", "persistent-shutdown"} {
		path := filepath.Join(p.Workspace, family)
		if family == "checkpoint-deletions" {
			if _, err := os.Lstat(path); !os.IsNotExist(err) {
				return zero, ErrRecoveryRequired
			}
			continue
		}
		for _, suffix := range []string{".intent.json", ".request.json", ".complete.json", ".fallback.json"} {
			if _, err := os.Lstat(filepath.Join(path, id+suffix)); !os.IsNotExist(err) {
				return zero, ErrRecoveryRequired
			}
		}
	}
	prepared, err := readPersistentPrepared(p.Workspace, id)
	if err != nil {
		return zero, err
	}
	launched, err := readPersistentLaunched(p.Workspace, id)
	if err != nil {
		return zero, err
	}
	runtime := *o.Runtime
	if launched.Validate(prepared) != nil || prepared.CommandSHA256 != o.Resume.CommandSHA256 || prepared.ProfileSHA256 != profileHash(p) || prepared.RuntimeProfileSHA256 != p.RuntimeShape().SHA256() || prepared.RuntimeUID != p.UID || prepared.RuntimeGID != p.GID || prepared.BootID != runtime.HostBootID || launched.Process.PID != runtime.PID || launched.Process.StartTicks != runtime.StartTicks || prepared.Cgroup.Device != runtime.CgroupDevice || prepared.Cgroup.Inode != runtime.CgroupInode {
		return zero, ErrRecoveryRequired
	}
	if err = validate(ctx, p, prepared, launched); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	// Revalidate protected journal identity after slow backing/network inspection.
	fresh, err := readCheckpointAccountingProjection(ctx, p)
	if err != nil || fresh.transitionOwners[q.Manifest.Source.SuspendOperationID].SHA256() != o.SHA256() {
		return zero, ErrRecoveryRequired
	}
	freshPrepared, err := readPersistentPrepared(p.Workspace, id)
	if err != nil || snapshotHash(freshPrepared) != snapshotHash(prepared) {
		return zero, ErrRecoveryRequired
	}
	freshLaunched, err := readPersistentLaunched(p.Workspace, id)
	if err != nil || snapshotHash(freshLaunched) != snapshotHash(launched) {
		return zero, ErrRecoveryRequired
	}
	hash, err := prepared.SHA256()
	if err != nil {
		return zero, err
	}
	result := CheckpointTransitionProbeResult{Version: 1, Probe: q, PreparedSHA256: hash, LaunchedSHA256: snapshotHash(launched), ObservedAt: time.Now().UTC(), Classification: "dead_transition_requires_terminal_authority"}
	if !result.ValidFor(q) || !q.ValidAt(time.Now().UTC()) {
		return zero, ErrRecoveryRequired
	}
	return result, nil
}
