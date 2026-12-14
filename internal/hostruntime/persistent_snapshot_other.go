//go:build !linux

package hostruntime

import (
	"context"
	"os"
)

func snapshotSourceSeals(context.Context, Profile, PersistentStatus) (retainedDiskSeal, retainedDiskSeal, error) {
	return retainedDiskSeal{}, retainedDiskSeal{}, ErrRecoveryRequired
}
func verifySnapshotPair(context.Context, string, snapshotRecord) error { return ErrRecoveryRequired }
func publishSnapshotPair(context.Context, string, Profile, snapshotRecord) error {
	return ErrRecoveryRequired
}
func deleteSnapshotPair(context.Context, string, snapshotRecord) error { return ErrRecoveryRequired }
func verifyRestoredPairAt(context.Context, *os.File, Profile, snapshotRestoreRecord) error {
	return ErrRecoveryRequired
}
func cloneSnapshotRestore(context.Context, string, snapshotRecord, *os.File, Profile, snapshotRestoreRecord) error {
	return ErrRecoveryRequired
}
func snapshotDeletedPairAbsent(context.Context, string, snapshotRecord) error {
	return ErrRecoveryRequired
}
