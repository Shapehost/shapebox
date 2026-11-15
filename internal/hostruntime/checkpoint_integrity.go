package hostruntime

import "github.com/ccycv/agents-cloud/internal/checkpoint"

// Integrity authority is limited to the one checkpoint named by the exact
// abort. Other members of the cleanup graph retain ordinary verification.
func checkpointCleanupIntegrity(c CheckpointCleanupCommand, pin CheckpointPin) *checkpoint.DiskRecoveryEvidence {
	if c.Abort == nil {
		return nil
	}
	a := c.Abort.Command
	if a.Resume.Manifest.CheckpointID != pin.CheckpointID || a.Resume.ManifestSHA256 != pin.ManifestSHA256 {
		return nil
	}
	return a.Refusal.Integrity
}
func checkpointCollectionIntegrityMatches(c CheckpointCleanupCommand, pin CheckpointPin, r checkpoint.CollectionReceipt) bool {
	expected := checkpointCleanupIntegrity(c, pin)
	if expected == nil {
		return r.Integrity == nil
	}
	return r.Integrity != nil && expected.SHA256() == r.Integrity.SHA256()
}
