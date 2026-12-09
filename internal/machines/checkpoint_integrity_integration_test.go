//go:build integration

package machines

import (
	"github.com/shapehost/shapebox/internal/checkpoint"
	"strings"
	"testing"
)

func checkpointIntegrityEvidence(m checkpoint.Manifest) checkpoint.DiskRecoveryEvidence {
	observed := strings.Repeat("e", 64)
	if observed == m.Artifacts.Memory.SHA256 {
		observed = strings.Repeat("d", 64)
	}
	return checkpoint.DiskRecoveryEvidence{Version: 1, CheckpointID: m.CheckpointID, ManifestSHA256: m.SHA256(), ProvenanceSHA256: strings.Repeat("a", 64), Memory: checkpoint.ArtifactObservation{ExpectedSHA256: m.Artifacts.Memory.SHA256, ObservedSHA256: observed, Bytes: m.Artifacts.Memory.Bytes, Device: 1, Inode: 2}, State: checkpoint.ArtifactObservation{ExpectedSHA256: m.Artifacts.State.SHA256, ObservedSHA256: m.Artifacts.State.SHA256, Bytes: m.Artifacts.State.Bytes, Device: 1, Inode: 3}}
}

// The helper observation is synthetic here; this proves CP authority/accounting
// and durable JSON binding, not independent artifact integrity attestation.
func TestCheckpointIntegrityColdRecoveryAuthorityAndHolds(t *testing.T) {
	testCheckpointColdRecovery(t, false, true)
}
