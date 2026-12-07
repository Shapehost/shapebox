//go:build linux

package hostruntime

import (
	"context"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// resumeRetirementRefusalFamily holds one durable refusal per refused
// retirement command, named by the retirement operation (CKP-103).
const resumeRetirementRefusalFamily = "checkpoint-resume-retirement-refusals"

// readRetirementRefusal returns the durable refusal of command c, or nil when
// none exists. A record under c's operation that is not a refusal of exactly c
// is a conflict.
func readRetirementRefusal(workspace string, c CheckpointResumeRetirementCommand) (*CheckpointResumeRetirementRefusal, error) {
	dir := filepath.Join(workspace, resumeRetirementRefusalFamily)
	if _, e := os.Lstat(dir); os.IsNotExist(e) {
		return nil, nil
	} else if e != nil {
		return nil, e
	}
	if e := trusted(dir, true); e != nil {
		return nil, e
	}
	raw, e := readJournalMode(filepath.Join(dir, c.OperationID+".json"), true)
	if os.IsNotExist(e) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var r CheckpointResumeRetirementRefusal
	if decode(raw, &r) != nil || !r.ValidFor(c) || r.Command.OperationID != c.OperationID {
		return nil, ErrProfileConflict
	}
	// A refusal read back is replayed, reported by lookup and settled on only
	// once its name is durable: the writer's no-replace rename is durable only
	// after the family directory fsync, which a crash or a failed fsync may
	// have skipped (as retirementWriteExactFrom does for a replayed record).
	fd, e := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	defer unix.Close(fd)
	if e = durableSyncDir(fd, "replay:"+resumeRetirementRefusalFamily); e != nil {
		return nil, e
	}
	return &r, nil
}

// retirementHistoryAbsent proves that no retirement or disposal record of the
// claimed attempt exists: no retirement intent, receipt or disposal receipt,
// no quarantine plan, no quarantined tree and no disposal intent. Every
// existing parent must be a trusted directory, so a substituted parent cannot
// hide a record. Anything other than a clean absence refuses.
func retirementHistoryAbsent(workspace, attempt string) error {
	probe, e := openFamilyProbe(workspace)
	if e != nil {
		return e
	}
	defer probe.Close()
	for _, v := range []struct{ dir, name string }{
		{"persistent-checkpoints", attempt + ".resume-retirement-intent.json"},
		{"persistent-checkpoints", attempt + ".resume-retired.json"},
		{"persistent-checkpoints", attempt + ".resume-disposed.json"},
		{"checkpoint-resume-retirements", attempt + ".json"},
		{"checkpoint-resume-quarantine", attempt},
		{"checkpoint-resume-disposals", attempt + ".json"},
	} {
		// SEC-90 slice 3: each parent is opened below the pinned workspace,
		// checked on its descriptor and probed below it.
		parent, e := probe.open(v.dir)
		if e != nil {
			return e
		}
		if parent == nil {
			continue
		}
		_, e = lstatJournalAt(parent, v.name)
		parent.Close()
		if !os.IsNotExist(e) {
			return ErrRecoveryRequired
		}
	}
	return nil
}

// refuseResumeRetirementLocked durably refuses q's command for reason. The
// caller holds the manager lock and the checkpoint abort lock for the whole
// call, so no retirement session (which holds the manager lock for its life)
// and no retirement execution of this checkpoint is in progress, and none can
// start before the refusal is durable.
//
// It returns cause unchanged when any retirement history of the attempt
// exists: an attempt that may already be referenced by a retirement intent
// keeps the completion path as its only exit. Otherwise the deadline is
// decided once, before the receipt (CKP-18); nothing after the stamp checks
// it. A refusal that is durable is returned as a typed error with no replay
// marker.
func refuseResumeRetirementLocked(ctx context.Context, workspace string, q CheckpointResumeRetirementPreparationRequest, reason string, cause error, hook func(string) error) error {
	if retirementHistoryAbsent(workspace, q.Command.Resume.Identity.OperationID) != nil {
		return cause
	}
	if e := trusted(workspace, true); e != nil {
		return e
	}
	if e := receiptHook(hook, "before_refusal_time"); e != nil {
		return e
	}
	refusedAt, e := receiptCompletionTime(ctx, q.ExpiresAt)
	if e != nil {
		return e
	}
	r := CheckpointResumeRetirementRefusal{Version: 1, Command: q.Command, RequestSHA256: q.SHA256(), Reason: reason, RefusedAt: refusedAt}
	if !r.StampedUnder(q) {
		return ErrRecoveryRequired
	}
	if e = receiptHook(hook, "refusal_stamped"); e != nil {
		return e
	}
	root, e := unix.Open(workspace, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	defer unix.Close(root)
	fd, e := retirementEnsureDirectory(root, resumeRetirementRefusalFamily)
	if e != nil {
		return e
	}
	unix.Close(fd)
	if e = retirementWriteExactFrom(root, resumeRetirementRefusalFamily, q.Command.OperationID+".json", r, resumeRetirementRefusalFamily); e != nil {
		return e
	}
	if e = receiptHook(hook, "refusal_published"); e != nil {
		return e
	}
	return &CheckpointResumeRetirementRefusedError{Refusal: freshReceipt(r)}
}

// LookupCheckpointResumeRetirementRefusal reports the durable refusal of
// exactly command c. It takes the same manager and profile locks as the
// retirement lookup and writes nothing.
func (f *PersistentFleet) LookupCheckpointResumeRetirementRefusal(ctx context.Context, c CheckpointResumeRetirementCommand) (CheckpointResumeRetirementRefusal, bool, error) {
	var z CheckpointResumeRetirementRefusal
	if !c.Valid() {
		return z, false, ErrInvalid
	}
	m, done, _, e := f.checkpointPrelaunchManager(ctx, c.Resume)
	if e != nil {
		return z, false, e
	}
	defer done()
	defer m.releasePrelaunchBorrowedLock(f)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lock == nil {
		m.lock, e = persistentProfileLock(m.p)
		if e != nil {
			return z, false, e
		}
	}
	r, e := readRetirementRefusal(m.p.Workspace, c)
	if e != nil || r == nil {
		return z, false, e
	}
	return *r, true, nil
}
