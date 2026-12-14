package hostruntime

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// CKP-105 S6 requires byte equality with the lost receipt. Even an authentic
// source-exit commitment does not pin the later v1 completion timestamp.
func TestSuspendV1OwnershipDoesNotDetermineReceipt(t *testing.T) {
	collect, _ := checkpointCollectFixture()
	first := collect.Target
	proof := &first.SourceExit
	// Use the commitment written by PersistentManager.Suspend, rather than
	// the fixture's placeholder digest.
	proof.ReceiptSHA256 = snapshotHash(struct {
		Manifest string
		Runtime  checkpoint.RuntimeIdentity
		ExitedAt time.Time
	}{first.Manifest.SHA256(), proof.Runtime, proof.ExitedAt})
	owner := checkpoint.Ownership{
		Version: 1, Revision: 1, Phase: "source_exited",
		CheckpointID:   first.Manifest.CheckpointID,
		ManifestSHA256: first.Manifest.SHA256(), SourceExit: proof,
	}
	if !owner.ValidFor(first.Manifest) {
		t.Fatal("invalid source-exit ownership")
	}

	first.CompletedAt = proof.ExitedAt.Add(time.Millisecond)
	second := first
	second.CompletedAt = first.CompletedAt.Add(time.Millisecond)
	encode := func(r SuspendResult) []byte {
		t.Helper()
		if !r.ValidFor(first.Command) || !owner.ValidFor(r.Manifest) || r.SourceExit != *owner.SourceExit {
			t.Fatal("candidate is not bound to the same command, manifest and exit proof")
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	if bytes.Equal(encode(first), encode(second)) {
		t.Fatal("expected distinct v1 journal bytes for different completion times")
	}
}
