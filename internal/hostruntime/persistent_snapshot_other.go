//go:build !linux

package hostruntime

import "context"

func snapshotSourceSeals(context.Context, Profile, string) (retainedDiskSeal, retainedDiskSeal, error) {
	return retainedDiskSeal{}, retainedDiskSeal{}, ErrRecoveryRequired
}
func verifySnapshotPair(context.Context, string, snapshotRecord) error { return ErrRecoveryRequired }
func publishSnapshotPair(context.Context, string, Profile, snapshotRecord) error {
	return ErrRecoveryRequired
}
func deleteSnapshotPair(context.Context, string, snapshotRecord) error { return ErrRecoveryRequired }
func verifyRestoredPair(context.Context, Profile, snapshotRestoreRecord) error {
	return ErrRecoveryRequired
}
func cloneSnapshotRestore(context.Context, string, snapshotRecord, Profile, snapshotRestoreRecord) error {
	return ErrRecoveryRequired
}
func snapshotDeletedPairAbsent(context.Context, string, snapshotRecord) error {
	return ErrRecoveryRequired
}
