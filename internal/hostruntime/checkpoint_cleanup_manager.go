package hostruntime

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const checkpointCleanupMetadataLimit = 512 << 10

func readCheckpointCleanupFile(path string) ([]byte, error) {
	raw, e := readCheckpointCleanupData(path)
	if e != nil {
		return nil, e
	}
	if e = syncDir(filepath.Dir(path)); e != nil {
		return nil, e
	}
	return raw, nil
}

// readCheckpointCleanupData is readCheckpointCleanupFile without the directory
// barrier, for a scan that fsyncs the directory once itself.
func readCheckpointCleanupData(path string) ([]byte, error) {
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size < 1 || st.Size > checkpointCleanupMetadataLimit {
		return nil, ErrRecoveryRequired
	}
	raw, e := io.ReadAll(io.LimitReader(f, checkpointCleanupMetadataLimit+1))
	if e != nil {
		return nil, e
	}
	// Every caller treats an existing record as committed evidence: a replay
	// that reports success, or that retires, collects, drains or unlinks on
	// its strength. The writer may have died before its fsyncs, or its
	// directory fsync may have failed, so complete both barriers here before
	// the record is trusted. A failed barrier is returned, never retried.
	if e = durableSyncFile(f, "read:"+filepath.Base(path)); e != nil {
		return nil, e
	}
	return raw, nil
}
func checkpointCleanupMatches(c CheckpointCleanupCommand, p Profile, g checkpointProjection) bool {
	return checkpointCleanupMatchesProfile(c, profileHash(p), g)
}
func checkpointCleanupMatchesProfile(c CheckpointCleanupCommand, profile string, g checkpointProjection) bool {
	return !g.active && checkpointCleanupAuthorityMatches(c, profile, g)
}
func checkpointCleanupAuthorityMatches(c CheckpointCleanupCommand, profile string, g checkpointProjection) bool {
	refs, complete := checkpointAllDisposalRefs(g)
	if !complete || !sameDisposalReferences(refs, c.ResumeDisposals) || len(g.resumeRetirements) != len(g.resumeRetired) || len(g.resumeRetired) != len(g.resumeDisposed) {
		return false
	}
	if !c.Valid() || c.ProfileSHA256 != profile || !g.present || len(g.suspends) != len(g.suspended) || len(g.resumes) != len(g.resumed)+len(g.resumeRetired) || len(c.Checkpoints) != len(g.suspended) {
		return false
	}
	if len(g.aborts) > 0 {
		if len(g.aborts) != 1 || len(g.aborted) != 1 || c.Abort == nil {
			return false
		}
		r, ok := g.aborted[c.Abort.Command.Resume.Identity.OperationID]
		if !ok || snapshotHash(r) != snapshotHash(*c.Abort) {
			return false
		}
	} else if c.Abort != nil {
		return false
	}
	if len(g.coldContainedRecoveries) > 0 {
		if len(g.coldContainedRecoveries) != 1 || len(g.coldContainedRecovered) != 1 || c.ContainedRecovery == nil {
			return false
		}
		r, ok := g.coldContainedRecovered[c.ContainedRecovery.Command.Cold.Identity.OperationID]
		if !ok || snapshotHash(r) != snapshotHash(*c.ContainedRecovery) {
			return false
		}
	} else if c.ContainedRecovery != nil {
		return false
	} else if len(g.coldLaunchRecoveries) > 0 {
		if len(g.coldLaunchRecoveries) != 1 || len(g.coldLaunchRecovered) != 1 || c.LaunchRecovery == nil {
			return false
		}
		r, ok := g.coldLaunchRecovered[c.LaunchRecovery.Command.Cold.Identity.OperationID]
		if !ok || snapshotHash(r) != snapshotHash(*c.LaunchRecovery) {
			return false
		}
	} else if c.LaunchRecovery != nil {
		return false
	} else if len(g.coldDisposals) > 0 {
		if len(g.coldDisposals) != 1 || len(g.coldDisposed) != 1 || c.Disposal == nil || c.Cold != nil || len(g.coldCompleted) != 0 {
			return false
		}
		r, ok := g.coldDisposed[c.Disposal.Command.Cold.Identity.OperationID]
		if !ok || snapshotHash(r) != snapshotHash(*c.Disposal) {
			return false
		}
	} else if c.Disposal != nil {
		return false
	} else if len(g.coldClaims) > 0 {
		if len(g.coldClaims) != 1 || len(g.coldCompleted) != 1 || c.Cold == nil {
			return false
		}
		r, ok := g.coldCompleted[c.Cold.Command.Abort.Command.Resume.Identity.OperationID]
		if !ok || snapshotHash(r) != snapshotHash(*c.Cold) {
			return false
		}
	} else if c.Cold != nil {
		return false
	}
	historicalGeneration := c.NodeGenerationSHA256
	if c.Cold != nil || c.Disposal != nil || c.LaunchRecovery != nil || c.ContainedRecovery != nil {
		historicalGeneration = c.Abort.Command.Resume.Identity.NodeGenerationSHA256
	}
	expected := make([]CheckpointPin, 0, len(g.suspended))
	latest := int64(0)
	current, hash := "", ""
	for _, s := range g.suspended {
		source := s.Manifest.Source
		if source.MachineID != c.MachineID || source.NodeID != c.NodeID || source.NodeGenerationSHA256 != historicalGeneration || source.DiskOwnerOperationID != c.DiskOwnerOperationID {
			return false
		}
		expected = append(expected, CheckpointPin{CheckpointID: s.Manifest.CheckpointID, ManifestSHA256: s.Manifest.SHA256()})
		if source.Generation > latest {
			latest = source.Generation
			current = source.StartOperationID
			hash = source.StartCommandSHA256
		}
	}
	for _, r := range g.resumed {
		if r.Command.Identity.MachineGeneration > latest {
			latest = r.Command.Identity.MachineGeneration
			current = r.Command.Identity.OperationID
			hash = r.Command.SHA256()
		}
	}
	if current != c.StartOperationID || hash != c.StartCommandSHA256 {
		return false
	}
	sort.Slice(expected, func(i, j int) bool { return expected[i].CheckpointID < expected[j].CheckpointID })
	for i := range expected {
		if expected[i] != c.Checkpoints[i] {
			return false
		}
	}
	return true
}
func checkpointCleanupCompleted(p Profile, g checkpointProjection) (CheckpointCleanupResult, bool, error) {
	var z CheckpointCleanupResult
	dir := filepath.Join(p.Workspace, "checkpoint-deletions")
	info, e := os.Lstat(dir)
	if os.IsNotExist(e) {
		return z, false, nil
	}
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !ownedByCurrentUser(info) {
		return z, false, ErrRecoveryRequired
	}
	f, e := os.Open(dir)
	if e != nil {
		return z, false, e
	}
	names, e := f.Readdirnames(3)
	f.Close()
	if e != nil && e != io.EOF || len(names) > 2 {
		return z, false, ErrRecoveryRequired
	}
	for _, n := range names {
		if n != "intent.json" && n != "completed.json" {
			return z, false, ErrRecoveryRequired
		}
	}
	raw, e := readCheckpointCleanupFile(filepath.Join(dir, "completed.json"))
	if os.IsNotExist(e) {
		return z, false, nil
	}
	if e != nil {
		return z, false, e
	}
	if decode(raw, &z) != nil || !z.ValidFor(z.Command) || !checkpointCleanupMatches(z.Command, p, g) {
		return z, false, ErrRecoveryRequired
	}
	raw, e = readCheckpointCleanupFile(filepath.Join(dir, "intent.json"))
	var c CheckpointCleanupCommand
	if e != nil || decode(raw, &c) != nil || c.SHA256() != z.Command.SHA256() {
		return z, false, ErrRecoveryRequired
	}
	return z, true, nil
}
func (m *PersistentManager) LookupCheckpointCleanup(ctx context.Context, c CheckpointCleanupCommand) (CheckpointCleanupResult, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z CheckpointCleanupResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	g, e := readCheckpointProjection(ctx, m.p)
	if e != nil {
		return z, false, e
	}
	r, found, e := checkpointCleanupCompleted(m.p, g)
	if e != nil || !found {
		return r, found, e
	}
	if !r.ValidFor(c) {
		return z, false, ErrProfileConflict
	}
	return r, true, nil
}
func (m *PersistentManager) CleanupCheckpoint(ctx context.Context, c CheckpointCleanupCommand) (CheckpointCleanupResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var z CheckpointCleanupResult
	if e := execRetirementLifecycleFence(m.p.Workspace); e != nil {
		return z, e
	}
	if !c.Valid() {
		return z, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, e
	}
	if m.closed {
		return z, ErrRecoveryRequired
	}
	if m.lock == nil {
		var err error
		m.lock, err = persistentProfileLock(m.p)
		if err != nil {
			return z, err
		}
	}
	// SEC-90 slice 3: the projection is read below the journal the exit
	// recovery then writes below.
	j, e := openCheckpointJournal(m.p.Workspace)
	if e != nil {
		return z, e
	}
	defer j.Close()
	if e = m.checkCleanupDirectory(j); e != nil {
		return z, e
	}
	g, e := readCheckpointProjectionIn(ctx, j, m.p)
	if e != nil {
		return z, e
	}
	if !checkpointCleanupAuthorityMatches(c, profileHash(m.p), g) {
		return z, ErrRecoveryRequired
	}
	if c.ContainedRecovery != nil {
		if e = verifyColdContainedRecoveredTarget(m.p.Workspace, *c.ContainedRecovery); e != nil {
			return z, e
		}
	}
	if c.LaunchRecovery != nil {
		if e = verifyColdLaunchRecoveredTarget(m.p.Workspace, *c.LaunchRecovery); e != nil {
			return z, e
		}
	}
	if c.Disposal != nil {
		if e = verifyColdDisposedTarget(m.p.Workspace, *c.Disposal); e != nil {
			return z, e
		}
	}
	if c.Cold != nil {
		if e = verifyCheckpointColdStopped(ctx, m.p.Workspace, *c.Cold); e != nil {
			return z, e
		}
	}
	if g.active {
		if e = m.recoverCheckpointExitIn(ctx, j, c, g, checkpointRecoveryResources(false, g.resumed[c.StartOperationID].Command.Manifest), checkpointRecoveryResources(true, g.resumed[c.StartOperationID].Command.Manifest)); e != nil {
			return z, e
		}
		g, e = readCheckpointProjectionIn(ctx, j, m.p)
		if e != nil {
			return z, e
		}
	}
	if !checkpointCleanupMatches(c, m.p, g) {
		return z, ErrRecoveryRequired
	}
	if old, found, err := checkpointCleanupCompleted(m.p, g); err != nil || found {
		if found && !old.ValidFor(c) {
			return z, ErrProfileConflict
		}
		return old, err
	}
	if m.closed {
		return z, ErrRecoveryRequired
	}
	if m.session != nil {
		if m.active.State != "suspended" && m.active.State != "stopped" && m.active.State != "checkpoint_exited" {
			return z, ErrBusy
		}
		if e = m.session.Stop(); e != nil {
			return z, e
		}
		m.session = nil
	}
	if m.lock == nil {
		m.lock, e = persistentProfileLock(m.p)
		if e != nil {
			return z, e
		}
	}
	dir, e := checkpointDirectory(m.p.Workspace, "checkpoint-deletions")
	if e != nil {
		return z, e
	}
	if raw, err := readCheckpointCleanupFile(filepath.Join(dir, "intent.json")); err == nil {
		var old CheckpointCleanupCommand
		if decode(raw, &old) != nil || old.SHA256() != c.SHA256() {
			return z, ErrProfileConflict
		}
	} else if !os.IsNotExist(err) {
		return z, err
	} else if err = writeExclusive(dir, "intent.json", c); err != nil {
		return z, err
	}
	store, e := m.openOwnedCheckpointStore()
	if e != nil {
		return z, e
	}
	defer store.Close()
	byID := map[string]SuspendResult{}
	runtimes := map[string]bool{}
	for _, s := range g.suspended {
		byID[s.Manifest.CheckpointID] = s
		runtimes[s.Command.Source.StartOperationID] = true
	}
	for id := range g.resumes {
		if _, retired := g.resumeRetired[id]; !retired {
			runtimes[id] = true
		}
	}
	runtimes[c.DiskOwnerOperationID] = true
	lineage, err := readRestartLineage(m.p.Workspace)
	if err != nil {
		return z, err
	}
	for id, phase := range lineage.Records {
		runtimes[id] = true
		runtimes[phase.Record.Spec.PreviousOperationID] = true
	}
	if e = checkpointCleanupInventory(m.p.Workspace, "persistent-disks", runtimes); e != nil {
		return z, e
	}
	captures := map[string]bool{}
	for _, pin := range c.Checkpoints {
		captures[pin.CheckpointID] = true
	}
	if e = checkpointCleanupInventory(m.p.Workspace, "checkpoint-captures", captures); e != nil {
		return z, e
	}
	for id := range g.aborted {
		if e = persistentDeletedAbsent(m.p.Workspace, id); e != nil {
			return z, e
		}
	}
	for id := range runtimes {
		if e = persistentDeleteResourcesAbsent(id); e != nil {
			return z, e
		}
	}
	// Each collector retains a durable inode plan across partial removal. All
	// debt remains until this final receipt, irrespective of collector progress.
	for _, pin := range c.Checkpoints {
		s := byID[pin.CheckpointID]
		integrity := checkpointCleanupIntegrity(c, pin)
		refs, ok := checkpointOwnerDisposalRefs(g, g.owners[s.Command.Source.SuspendOperationID])
		if !ok {
			return z, ErrRecoveryRequired
		}
		if integrity != nil {
			_, e = store.RetireDamaged(ctx, pin.CheckpointID, pin.ManifestSHA256, *integrity)
		} else if len(refs) > 0 {
			_, e = store.RetireAfterResumeDisposals(ctx, pin.CheckpointID, pin.ManifestSHA256, refs)
		} else {
			_, e = store.Retire(ctx, pin.CheckpointID, pin.ManifestSHA256)
		}
		if e != nil {
			_, owner, readErr := store.ReadOwnershipMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256)
			if readErr != nil || owner.Phase != "retired" {
				return z, errors.Join(e, readErr)
			}
		}
		if integrity != nil {
			_, e = store.CollectDamaged(ctx, pin.CheckpointID, pin.ManifestSHA256, *integrity)
		} else if len(refs) > 0 {
			_, e = store.CollectAfterResumeDisposals(ctx, pin.CheckpointID, pin.ManifestSHA256, refs)
		} else {
			_, e = store.Collect(ctx, pin.CheckpointID, pin.ManifestSHA256)
		}
		if e != nil {
			return z, e
		}
		if e = checkpointRemoveCapture(ctx, m.p, s.Manifest); e != nil {
			return z, e
		}
	}
	for id, r := range g.resumes {
		if _, retired := g.resumeRetired[id]; retired {
			if e = persistentDeletedAbsent(m.p.Workspace, id); e != nil {
				return z, e
			}
			continue
		}
		if e = checkpointRemoveBacking(ctx, m.p, id, r.Manifest); e != nil {
			return z, e
		}
	}
	for id := range runtimes {
		if e = checkpointRemoveRuntime(m.p, id); e != nil {
			return z, e
		}
	}
	for _, pin := range c.Checkpoints {
		receipt, done, err := store.ReadCollectionMetadata(ctx, pin.CheckpointID, pin.ManifestSHA256)
		if err != nil || !done || !receipt.Valid() || !checkpointCollectionIntegrityMatches(c, pin, receipt) {
			return z, ErrRecoveryRequired
		}
	}
	now := time.Now().UTC()
	deleted := DeleteReceipt{Version: 1, Scope: "persistent_linux_delete", OriginalOperationID: c.StartOperationID, CommandSHA256: c.StartCommandSHA256, DeleteOperationID: c.OperationID, ProfileSHA256: c.ProfileSHA256, DeletedAt: now, RuntimeStopped: true, DisksRemoved: true}
	z = CheckpointCleanupResult{Version: 1, Command: c, Deleted: deleted, CompletedAt: now, ArtifactsRemoved: true}
	if !z.ValidFor(c) {
		return CheckpointCleanupResult{}, ErrRecoveryRequired
	}
	if e = writeExclusive(dir, "completed.json", z); e != nil {
		return CheckpointCleanupResult{}, e
	}
	return z, nil
}
func (f *PersistentFleet) CleanupCheckpoint(ctx context.Context, c CheckpointCleanupCommand) (CheckpointCleanupResult, error) {
	var z CheckpointCleanupResult
	if !c.Valid() {
		return z, ErrInvalid
	}
	f.mu.Lock()
	m, v, e := f.checkpointSourceLocked(c.StartOperationID, c.StartCommandSHA256, c.DiskOwnerOperationID)
	if e != nil {
		f.mu.Unlock()
		return z, e
	}
	entries, err := f.entries()
	if err != nil {
		f.mu.Unlock()
		return z, err
	}
	graph, err := readCheckpointProjection(ctx, m.p)
	if err != nil {
		f.mu.Unlock()
		return z, err
	}
	legacy, err := readRestartLineage(m.p.Workspace)
	if err != nil {
		f.mu.Unlock()
		return z, err
	}
	for _, entry := range entries {
		if entry.Owner == v.Owner && checkpointRoutePending(entry, graph) {
			if _, known := legacy.Records[entry.OperationID]; !known {
				f.mu.Unlock()
				return z, ErrRecoveryRequired
			}
		}
	}
	work, done, e := f.beginCheckpointLocked(ctx, v.Owner)
	f.mu.Unlock()
	if e != nil {
		return z, e
	}
	defer done()
	return m.CleanupCheckpoint(work, c)
}
func (f *PersistentFleet) LookupCheckpointCleanup(ctx context.Context, c CheckpointCleanupCommand) (CheckpointCleanupResult, bool, error) {
	var z CheckpointCleanupResult
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	f.mu.Lock()
	m, v, e := f.checkpointSourceLocked(c.StartOperationID, c.StartCommandSHA256, c.DiskOwnerOperationID)
	if e == nil && f.checkpointActivities[v.Owner] != nil {
		e = ErrBusy
	}
	f.mu.Unlock()
	if e != nil {
		return z, false, e
	}
	return m.LookupCheckpointCleanup(ctx, c)
}

func checkpointCleanupInventory(workspace, name string, allowed map[string]bool) error {
	dir := filepath.Join(workspace, name)
	info, e := os.Lstat(dir)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 || !ownedByCurrentUser(info) {
		return ErrRecoveryRequired
	}
	f, e := os.Open(dir)
	if e != nil {
		return e
	}
	entries, e := f.Readdirnames(2049)
	f.Close()
	if e != nil && e != io.EOF || len(entries) > 2048 {
		return ErrRecoveryRequired
	}
	for _, entry := range entries {
		if !allowed[entry] {
			return ErrRecoveryRequired
		}
	}
	return nil
}

func (m *PersistentManager) cleanupLockMatches(j *checkpointJournal) bool {
	if m.lock == nil || j.root == nil {
		return false
	}
	lock, err := m.lock.Stat()
	root, statErr := j.root.Stat()
	return err == nil && statErr == nil && os.SameFile(lock, root)
}

func (m *PersistentManager) checkCleanupDirectory(j *checkpointJournal) error {
	// Reject unknown entries, including any inspection hold, before exit
	// recovery can write intent or stop the session under an older grant.
	if !m.cleanupLockMatches(j) {
		return ErrRecoveryRequired
	}
	deletions, err := openPrivateJournalBeneath(j.root, "checkpoint-deletions")
	if err == nil {
		names, readErr := listJournalAt(deletions, 3)
		deletions.Close()
		if readErr != nil || len(names) > 2 {
			return ErrRecoveryRequired
		}
		for _, name := range names {
			if name != "intent.json" && name != "completed.json" {
				return ErrRecoveryRequired
			}
		}
	} else if !os.IsNotExist(err) {
		return ErrRecoveryRequired
	}
	return nil
}
