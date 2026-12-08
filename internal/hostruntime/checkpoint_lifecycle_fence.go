package hostruntime

// checkpointLifecycleFenceNames bounds the journal listing the fence reads.
const checkpointLifecycleFenceNames = 8192

// checkpointLifecycleFence prevents legacy cold lifecycle operations from
// bypassing checkpoint ownership. Close/stopLocked deliberately remain unfenced
// so service shutdown can still terminate an owned child.
func checkpointLifecycleFence(workspace string) error {
	return checkpointFence(workspace, false)
}

// checkpointRetirementFence is the fence of the two paths that take a dead
// owner out of service: the dead-owner retirement (RecoverStopped) and the
// delete. Beside settled suspend aborts it also admits suspends settled as
// failed by the R4 residue disposal (CKP-105 S5b): their owner is dead, and
// owner decision Q6 lets it leave service by delete only. Start, restart and
// every other lifecycle path keep checkpointLifecycleFence, which refuses
// them, so no path returns such an owner to service.
func checkpointRetirementFence(workspace string) error {
	return checkpointFence(workspace, true)
}

func checkpointFence(workspace string, retirement bool) error {
	j, err := openCheckpointJournal(workspace)
	if err != nil {
		if e := execRetirementLifecycleFence(workspace); e != nil {
			return e
		}
		return err
	}
	defer j.Close()
	return checkpointFenceIn(j, workspace, retirement)
}

// checkpointFenceIn is checkpointFence on the journal j holds (SEC-90 slice
// 3): checked, listed and read below its descriptor, and still the
// directory at its name and private when the fence returns.
func checkpointFenceIn(j *checkpointJournal, workspace string, retirement bool) error {
	if err := execRetirementLifecycleFence(workspace); err != nil {
		return err
	}
	if !j.exists() {
		return nil
	}
	names, err := j.names(checkpointLifecycleFenceNames)
	if err != nil || len(names) > checkpointLifecycleFenceNames {
		return ErrRecoveryRequired
	}
	// An owner whose only records are settled suspend aborts is an ordinary
	// owner again (CKP-105 S3, docs/design/checkpoint-post-pause-recovery.md
	// §4.4). Suspends settled as failed (S5b) pass the retirement fence only;
	// anything else keeps the fence.
	if len(names) != 0 {
		_, failed, ok := settledSuspendJournalKinds(j.dir, names)
		if !ok || (failed != 0 && !retirement) {
			return ErrRecoveryRequired
		}
	}
	if sameJournalEntry(j.root, checkpointJournalName, j.dir) != nil {
		return ErrRecoveryRequired
	}
	if st, err := journalStat(j.dir); err != nil || !journalPrivateDirectory(st) {
		return ErrRecoveryRequired
	}
	return nil
}
