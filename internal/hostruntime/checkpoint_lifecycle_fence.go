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

// checkpointStopFence is checkpointLifecycleFence for the authorized stop
// (persistent_shutdown.go, CKP-121). owned reports that the fence refuses
// only because checkpoint records own the workspace: the exec retirement
// fence passes, and the journal opens, lists within its bound, is still the
// private directory at its name, and holds records other than settled
// suspends. Only then may the stop take the checkpoint stop path, which
// reads those records strictly and refuses any it cannot prove. Every other
// refusal (the exec retirement fence's own error, a journal that cannot be
// opened, listed or trusted, settled suspend records that do not verify,
// suspends settled as failed) comes back with owned false, and the stop
// fails closed with it, as Start, Stop and Restart do. err is always
// checkpointLifecycleFence's result.
func checkpointStopFence(workspace string) (owned bool, err error) {
	return checkpointFenceOwned(workspace, false)
}

func checkpointFence(workspace string, retirement bool) error {
	_, err := checkpointFenceOwned(workspace, retirement)
	return err
}

// checkpointFenceOwned is checkpointFence that also reports whether its
// refusal is the checkpoint records' ownership (checkpointStopFence).
func checkpointFenceOwned(workspace string, retirement bool) (bool, error) {
	j, err := openCheckpointJournal(workspace)
	if err != nil {
		if e := execRetirementLifecycleFence(workspace); e != nil {
			return false, e
		}
		return false, err
	}
	defer j.Close()
	return checkpointFenceOwnedIn(j, workspace, retirement)
}

// checkpointFenceIn is checkpointFence on the journal j holds (SEC-90 slice
// 3): checked, listed and read below its descriptor, and still the
// directory at its name and private when the fence returns.
func checkpointFenceIn(j *checkpointJournal, workspace string, retirement bool) error {
	_, err := checkpointFenceOwnedIn(j, workspace, retirement)
	return err
}

// checkpointFenceOwnedIn is checkpointFenceIn that also reports whether its
// refusal is the checkpoint records' ownership. Ownership is reported only
// once every integrity check of the journal has passed; it is always
// ErrRecoveryRequired, as the fence's refusal was.
func checkpointFenceOwnedIn(j *checkpointJournal, workspace string, retirement bool) (bool, error) {
	if err := execRetirementLifecycleFence(workspace); err != nil {
		return false, err
	}
	if !j.exists() {
		return false, nil
	}
	names, err := j.names(checkpointLifecycleFenceNames)
	if err != nil || len(names) > checkpointLifecycleFenceNames {
		return false, ErrRecoveryRequired
	}
	// An owner whose only records are settled suspend aborts is an ordinary
	// owner again (CKP-105 S3, docs/design/checkpoint-post-pause-recovery.md
	// §4.4). Suspends settled as failed (S5b) pass the retirement fence only:
	// their owner is dead, not owned by a live checkpoint. Records named as
	// settled suspends that do not read, decode, bind or sync as one are a
	// damaged journal, not an owner. Any other record keeps the fence as the
	// checkpoint's ownership.
	owned := false
	if len(names) != 0 {
		_, failed, ok := settledSuspendJournalKinds(j.dir, names)
		switch {
		case ok && failed != 0 && !retirement:
			return false, ErrRecoveryRequired
		case !ok && settledSuspendNamesOnly(names):
			return false, ErrRecoveryRequired
		case !ok:
			owned = true
		}
	}
	if sameJournalEntry(j.root, checkpointJournalName, j.dir) != nil {
		return false, ErrRecoveryRequired
	}
	if st, err := journalStat(j.dir); err != nil || !journalPrivateDirectory(st) {
		return false, ErrRecoveryRequired
	}
	if owned {
		return true, ErrRecoveryRequired
	}
	return false, nil
}

// settledSuspendNamesOnly reports whether names group into settled suspend
// name sets only (settledSuspendShape), whatever the records hold.
func settledSuspendNamesOnly(names []string) bool {
	sets, ok := settledSuspendNameSets(names)
	if !ok || len(sets) == 0 {
		return false
	}
	for _, set := range sets {
		if settledSuspendShape(set) == "" {
			return false
		}
	}
	return true
}
