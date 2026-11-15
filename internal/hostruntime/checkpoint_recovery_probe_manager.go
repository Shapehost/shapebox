package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// ProbeCheckpointRecovery observes retained ownership only. It never adopts or
// signals a process, drains resources, publishes exits, or releases reservations.
func (f *PersistentFleet) ProbeCheckpointRecovery(ctx context.Context, q CheckpointRecoveryProbe) (CheckpointRecoveryProbeResult, error) {
	var zero CheckpointRecoveryProbeResult
	if !q.ValidAt(time.Now().UTC()) {
		return zero, ErrInvalid
	}
	c := q.Resume.Command
	f.mu.Lock()
	entries, err := f.entries()
	if err != nil {
		f.mu.Unlock()
		return zero, err
	}
	entry, ok := entries[c.Identity.OperationID]
	if !ok || entry.CommandSHA256 != c.SHA256() || entry.Owner != c.Manifest.Source.DiskOwnerOperationID {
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
	return m.probeCheckpointRecovery(call, q, checkpointProbeResources(c.Manifest))
}

func (m *PersistentManager) probeCheckpointRecovery(ctx context.Context, q CheckpointRecoveryProbe, validate persistentRecoveryProof) (CheckpointRecoveryProbeResult, error) {
	var zero CheckpointRecoveryProbeResult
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
	graph, err := readCheckpointProjection(ctx, m.p)
	if err != nil {
		return zero, err
	}
	return validateCheckpointRecoveryProbe(ctx, m.p, q, graph, validate)
}

func validateCheckpointRecoveryProbe(ctx context.Context, p Profile, q CheckpointRecoveryProbe, g checkpointProjection, validate persistentRecoveryProof) (CheckpointRecoveryProbeResult, error) {
	var zero CheckpointRecoveryProbeResult
	if !q.ValidAt(time.Now().UTC()) || ctx.Err() != nil {
		return zero, ErrRecoveryRequired
	}
	r, ok := g.resumed[q.Resume.Runtime.OperationID]
	if !ok || snapshotHash(r) != snapshotHash(q.Resume) || !g.active {
		return zero, ErrRecoveryRequired
	}
	c := r.Command
	// Reuse the existing exact whole-graph binding predicate, without issuing a
	// cleanup command or invoking any mutation. Every retained pin is included.
	binding := CheckpointCleanupCommand{Version: 1, OperationID: q.ChallengeID, MachineID: c.Manifest.Source.MachineID, NodeID: c.Manifest.Source.NodeID, NodeGenerationSHA256: c.Identity.NodeGenerationSHA256, StartOperationID: c.Identity.OperationID, StartCommandSHA256: c.SHA256(), DiskOwnerOperationID: c.Manifest.Source.DiskOwnerOperationID, ProfileSHA256: profileHash(p)}
	for _, s := range g.suspended {
		binding.Checkpoints = append(binding.Checkpoints, CheckpointPin{CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256()})
	}
	sort.Slice(binding.Checkpoints, func(i, j int) bool { return binding.Checkpoints[i].CheckpointID < binding.Checkpoints[j].CheckpointID })
	if !checkpointCleanupAuthorityMatches(binding, profileHash(p), g) {
		return zero, ErrRecoveryRequired
	}
	if _, ok := g.stops[c.Identity.OperationID]; ok {
		return zero, ErrRecoveryRequired
	}
	for _, suffix := range []string{".intent.json", ".request.json", ".complete.json", ".fallback.json"} {
		if _, err := os.Lstat(filepath.Join(p.Workspace, "persistent-shutdown", c.Identity.OperationID+suffix)); !os.IsNotExist(err) {
			return zero, ErrRecoveryRequired
		}
	}
	if _, err := os.Lstat(filepath.Join(p.Workspace, "checkpoint-deletions")); !os.IsNotExist(err) {
		return zero, ErrRecoveryRequired
	}
	owner := g.owners[c.Manifest.Source.SuspendOperationID]
	identity := c.ResumeIdentity()
	if owner.Phase != "resume_running" || owner.ResumeExit != nil || owner.Resume == nil || *owner.Resume != identity || owner.Runtime == nil || *owner.Runtime != r.Runtime {
		return zero, ErrRecoveryRequired
	}
	for _, o := range g.owners {
		if o.Resume != nil && o.ResumeExit == nil && o.Resume.OperationID != c.Identity.OperationID {
			return zero, ErrRecoveryRequired
		}
	}
	prepared, err := readPersistentPrepared(p.Workspace, c.Identity.OperationID)
	if err != nil {
		return zero, err
	}
	launched, err := readPersistentLaunched(p.Workspace, c.Identity.OperationID)
	if err != nil {
		return zero, err
	}
	if launched.Validate(prepared) != nil || prepared.CommandSHA256 != c.SHA256() || prepared.ProfileSHA256 != profileHash(p) || prepared.BootID != r.Runtime.HostBootID || launched.Process.PID != r.Runtime.PID || launched.Process.StartTicks != r.Runtime.StartTicks || prepared.Cgroup.Device != r.Runtime.CgroupDevice || prepared.Cgroup.Inode != r.Runtime.CgroupInode {
		return zero, ErrRecoveryRequired
	}
	if err = validate(ctx, p, prepared, launched); err != nil {
		return zero, err
	}
	if err = ctx.Err(); err != nil {
		return zero, err
	}
	preparedSHA, err := prepared.SHA256()
	if err != nil {
		return zero, err
	}
	result := CheckpointRecoveryProbeResult{Version: 1, Probe: q, RequestSHA256: q.SHA256(), PreparedSHA256: preparedSHA, LaunchedSHA256: snapshotHash(launched), ObservedAt: time.Now().UTC(), Classification: "dead_resume_recovery_required"}
	if !q.ValidAt(time.Now().UTC()) || !result.ValidFor(q) {
		return zero, ErrRecoveryRequired
	}
	return result, nil
}

// Observation completion must not call releaseIdle: its accounting path can
// instantiate managers and sweep journals. Only the in-memory gate is released.
func (f *PersistentFleet) beginRecoveryObservationLocked(ctx context.Context, owner string) (context.Context, func(), error) {
	if f.closed || ctx.Err() != nil {
		return nil, nil, ErrBusy
	}
	if f.checkpointActivities == nil {
		f.checkpointActivities = map[string]*fleetCheckpointActivity{}
	}
	if f.checkpointActivities[owner] != nil {
		return nil, nil, ErrBusy
	}
	call, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(f.ctx, cancel)
	activity := &fleetCheckpointActivity{cancel: cancel, done: make(chan struct{})}
	f.checkpointActivities[owner] = activity
	return call, func() {
		cancel()
		stop()
		f.mu.Lock()
		delete(f.checkpointActivities, owner)
		close(activity.done)
		f.mu.Unlock()
	}, nil
}
