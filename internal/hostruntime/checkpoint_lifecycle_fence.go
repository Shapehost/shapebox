package hostruntime

import (
	"io"
	"os"
	"path/filepath"
)

// checkpointLifecycleFence prevents legacy cold lifecycle operations from
// bypassing checkpoint ownership. Close/stopLocked deliberately remain unfenced
// so service shutdown can still terminate an owned child.
func checkpointLifecycleFence(workspace string) error {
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
	names, err := f.Readdirnames(1)
	if len(names) != 0 || err != io.EOF {
		return ErrRecoveryRequired
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(actual, after) || !after.IsDir() || after.Mode().Perm() != 0700 || !ownedByCurrentUser(after) {
		return ErrRecoveryRequired
	}
	return nil
}
