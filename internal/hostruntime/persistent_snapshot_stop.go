package hostruntime

import (
	"context"
	"os"
)

// The checkpoint manager retains its exclusive workspace lock after a stop.
// Under m.mu, duplicate that descriptor rather than attempting a second flock.
// Recheck the named workspace and reboot fence just as for fresh admission.
func (m *PersistentManager) snapshotLock() (*os.File, error) {
	if m.lock == nil {
		return persistentProfileLock(m.p)
	}
	held, err := m.lock.Stat()
	if err != nil {
		return nil, err
	}
	named, err := os.Lstat(m.p.Workspace)
	if err != nil || !os.SameFile(held, named) {
		return nil, ErrRecoveryRequired
	}
	if err = recoveryAdmissionFence(m.p); err != nil {
		return nil, err
	}
	return pinPersistentWorkspace(m.lock, m.p.Workspace)
}

// Choose the authoritative journal before looking for a stopped receipt.
// Never fall back to ordinary history after a checkpoint validation failure.
func (m *PersistentManager) snapshotStopped(ctx context.Context, lock *os.File, c SnapshotCommand) (PersistentStatus, error) {
	var zero, st PersistentStatus
	j, err := openCheckpointJournalIn(int(lock.Fd()), m.p.Workspace)
	if err != nil {
		return zero, err
	}
	defer j.Close()
	if owned, err := checkpointFenceOwnedIn(j, m.p.Workspace, false); owned {
		g, err := readCheckpointProjectionIn(ctx, j, m.p)
		if err != nil {
			return zero, err
		}
		if !snapshotResumeMatches(g, c) || sameJournalEntry(j.root, checkpointJournalName, j.dir) != nil {
			return zero, ErrRecoveryRequired
		}
		if _, err := lstatJournalAt(lock, "checkpoint-deletions"); !os.IsNotExist(err) {
			return zero, ErrRecoveryRequired
		}
		r := g.resumed[c.SourceStartOperationID]
		if err = m.snapshotResumeHistory(lock, r); err != nil {
			return zero, err
		}
		st = g.stopped[c.SourceStartOperationID]
	} else if err != nil {
		return zero, err
	} else {
		history, err := m.historyLocked(lock, "")
		if err != nil {
			return zero, err
		}
		st = history[c.SourceStartOperationID]
	}
	if st.State != "stopped" || st.OperationID != c.SourceStartOperationID || st.ProfileSHA256 != profileHash(m.p) || !st.ValidObservation() || st.CommandSHA256 != c.SourceStartCommandSHA256 || st.Shutdown == nil || st.Shutdown.Outcome != "guest_shutdown_observed" || st.Shutdown.RootFilesystem == nil || st.Shutdown.DataFilesystem == nil || st.Shutdown.StopOperationID != c.StopOperationID || ShutdownEvidenceSHA256(*st.Shutdown) != c.ShutdownEvidenceSHA256 {
		return zero, ErrRecoveryRequired
	}
	return st, nil
}

// Admit only a direct, ordinary warm resume of the original owner. The
// projection already verifies the capture, ownership, resume, network,
// exit and authorized stop records. More complex lineages stay closed.
func snapshotResumeMatches(g checkpointProjection, c SnapshotCommand) bool {
	if !g.present || g.active || len(g.suspends) != 1 || len(g.resumes) != 1 || len(g.stopped) != 1 || len(g.recovered) != 0 || len(g.aborts) != 0 {
		return false
	}
	id := c.SourceStartOperationID
	r, ok := g.resumed[id]
	if !ok || r.Command.Version != 1 || r.Command.SHA256() != c.SourceStartCommandSHA256 {
		return false
	}
	src, target := r.Command.Manifest.Source, r.Command.Identity
	owner := g.owners[src.SuspendOperationID]
	return owner.Resume != nil && *owner.Resume == r.Command.ResumeIdentity() && owner.Phase == "resume_exited" && owner.Runtime != nil && *owner.Runtime == r.Runtime &&
		owner.ResumeExit != nil && *owner.ResumeExit == g.exited[id] &&
		src.StartOperationID == c.DiskOwnerOperationID && src.DiskOwnerOperationID == c.DiskOwnerOperationID &&
		src.ProjectID == c.ProjectID && src.MachineID == c.SourceMachineID && src.NodeID == c.SourceNodeID &&
		src.ArtifactPolicyID == c.ArtifactPolicyID && src.KernelSHA256 == c.KernelSHA256 &&
		src.InitrdSHA256 == c.InitrdSHA256 && src.RootFSSHA256 == c.RootFSSHA256 && src.DataDiskSHA256 == c.DataDiskSHA256 &&
		target.MachineGeneration == c.SourceGeneration && target.AssignmentID == c.SourceAssignmentID &&
		target.AssignmentEpoch == c.SourceAssignmentEpoch && target.NodeGenerationSHA256 == c.SourceNodeGenerationSHA256
}

// A direct suspend ended the original runtime without an ordinary stop.
// Require both original start records, no cold successor or conflicting stop,
// and the resumed runtime's own launch bound to its prepared disk identities.
func (m *PersistentManager) snapshotResumeHistory(lock *os.File, r ResumeResult) error {
	src := r.Command.Manifest.Source
	dir, err := openPersistentJournal(lock, persistentJournalName)
	if err != nil {
		return err
	}
	defer dir.Close()
	names, err := listJournalAt(dir, 3)
	if err != nil || len(names) != 2 {
		return ErrRecoveryRequired
	}
	var intent, started PersistentStatus
	for suffix, status := range map[string]*PersistentStatus{".intent.json": &intent, ".started.json": &started} {
		raw, err := readJournalModeAt(dir, src.StartOperationID+suffix, true)
		if err != nil || decode(raw, status) != nil || status.OperationID != src.StartOperationID ||
			status.CommandSHA256 != src.StartCommandSHA256 || status.ProfileSHA256 != profileHash(m.p) ||
			status.NetworkMode != src.NetworkMode || !sameRuntimeProfile(status.RuntimeProfile, m.p.RuntimeProfile) ||
			status.RuntimeProfileSHA256 != m.p.RuntimeProfileSHA256 || status.Shutdown != nil {
			return ErrRecoveryRequired
		}
	}
	if intent.State != "starting" || intent.Version != started.Version || intent.Scope != started.Scope ||
		!intent.StartedAt.Equal(started.StartedAt) || started.State != "running" || !started.ValidObservation() ||
		started.GuestBootID != src.GuestBootID || sameJournalEntry(lock, persistentJournalName, dir) != nil {
		return ErrRecoveryRequired
	}
	id := r.Runtime.OperationID
	prepared, err := readPersistentPrepared(m.p.Workspace, id)
	if err != nil {
		return err
	}
	launched, err := readPersistentLaunched(m.p.Workspace, id)
	if err != nil {
		return err
	}
	if launched.Validate(prepared) != nil || prepared.CommandSHA256 != r.Runtime.CommandSHA256 ||
		prepared.ProfileSHA256 != r.Command.ProfileSHA256 || prepared.NetworkMode != src.NetworkMode ||
		prepared.RootSize != r.Command.Manifest.Artifacts.Root.Bytes || prepared.DataSize != r.Command.Manifest.Artifacts.Data.Bytes ||
		prepared.BootID != r.Runtime.HostBootID || launched.Process.PID != r.Runtime.PID || launched.Process.StartTicks != r.Runtime.StartTicks ||
		prepared.Cgroup.Device != r.Runtime.CgroupDevice || prepared.Cgroup.Inode != r.Runtime.CgroupInode {
		return ErrRecoveryRequired
	}
	return nil
}
