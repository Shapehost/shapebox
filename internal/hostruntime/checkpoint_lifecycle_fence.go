package hostruntime

import (
	"io"
	"os"
	"path/filepath"
)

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
	if err := execRetirementLifecycleFence(workspace); err != nil {
		return err
	}
	path := filepath.Join(workspace, "persistent-checkpoints")
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return ErrRecoveryRequired
	}
	f, err := os.Open(path)
	if err != nil {
		return ErrRecoveryRequired
	}
	defer f.Close()
	actual, err := f.Stat()
	if err != nil || !os.SameFile(st, actual) {
		return ErrRecoveryRequired
	}
	names, err := f.Readdirnames(checkpointLifecycleFenceNames + 1)
	if err != nil && err != io.EOF || len(names) > checkpointLifecycleFenceNames {
		return ErrRecoveryRequired
	}
	// An owner whose only records are settled suspend aborts is an ordinary
	// owner again (CKP-105 S3, docs/design/checkpoint-post-pause-recovery.md
	// §4.4). Suspends settled as failed (S5b) pass the retirement fence only;
	// anything else keeps the fence.
	if len(names) != 0 {
		_, failed, ok := settledSuspendJournalKinds(path, names)
		if !ok || (failed != 0 && !retirement) {
			return ErrRecoveryRequired
		}
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(actual, after) || !after.IsDir() || after.Mode().Perm() != 0700 || !ownedByCurrentUser(after) {
		return ErrRecoveryRequired
	}
	return nil
}
