//go:build !linux && !darwin

package serviceinstall

import "testing"

// The protected inventory directories are available only on Linux and Darwin.
func testRollbackRecovery(t *testing.T, _ rollbackSnapshotSigner, _ upgradeCurrentReply) {
	t.Run("recover", func(t *testing.T) { t.Skip("requires protected inventory directories") })
}

func testRollbackStorage(t *testing.T, _ rollbackSnapshotSigner, _ upgradeCurrentReply) {
	t.Run("store", func(t *testing.T) { t.Skip("requires protected observation directory") })
}
