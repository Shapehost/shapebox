//go:build integration && ops19lab && linux && amd64

package hostruntime

// RecoveryFixtureExt4 uses the same bounded superblock check as a clean
// shutdown. It makes no claim about the guest's shutdown or workload.
func RecoveryFixtureExt4(disk []byte) (FilesystemCleanEvidence, error) {
	if len(disk) != 128<<20 {
		return FilesystemCleanEvidence{}, ErrOfflineFilesystemUnverified
	}
	return offlineExt4Superblock(disk[1024:2048], int64(len(disk)))
}
