//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// A successful rotation invalidates the old expected hash, even if its
// acknowledgement was lost. Reconcile with a confirmed read before retrying.
func TestCheckpointDiscoveryRefreshCommitConfirmation(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	cp, _, err := s.Suspend(ctx, "operator", execProject, start.MachineID, "suspend")
	if err != nil {
		t.Fatal(err)
	}
	read := func(store *Store) (CheckpointOperation, error) {
		return store.GetCheckpoint(ctx, "operator", execProject, cp.ID)
	}
	refresh := func(store *Store, hash string) (CheckpointOperation, bool, error) {
		return store.RefreshCheckpointDiscovery(ctx, "operator", execProject, cp.ID, hash)
	}
	prior := cp.Discovery.SHA256()
	holds := suspendLifecycle(t, db, ctx, cp.ID)
	for _, commit := range []bool{false, true} {
		got, replay, err := refresh(unconfirmedRelease(t, ctx, s, commit), prior)
		checkRecoveryError(t, "unexpired refresh", err, got, replay)
	}
	// Move only the synthetic challenge window into the past.
	expired := cp.Discovery
	expired.IssuedAt = expired.IssuedAt.Add(-2 * time.Minute)
	expired.ExpiresAt = expired.ExpiresAt.Add(-2 * time.Minute)
	raw, err := json.Marshal(expired)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE machine_checkpoints SET discovery=$2,discovery_expires_at=$3 WHERE id=$1`, cp.ID, string(raw), expired.ExpiresAt); err != nil {
		t.Fatal(err)
	}
	var hash string
	for _, commit := range []bool{false, true} {
		fault := unconfirmedRelease(t, ctx, s, commit)
		got, replay, err := refresh(fault, expired.SHA256())
		checkRecoveryError(t, "expired refresh", err, got, replay)
		got, err = read(fault)
		checkRecoveryError(t, "checkpoint read", err, got)
		current, err := read(s)
		if err != nil || current.ID != cp.ID || current.Discovery.Source != expired.Source || (current.Discovery.ChallengeID != expired.ChallengeID) != commit || suspendLifecycle(t, db, ctx, cp.ID) != holds {
			t.Fatal("refresh persistence", commit, err)
		}
		hash = current.Discovery.SHA256()
	}
	if _, _, err = refresh(s, expired.SHA256()); !errors.Is(err, ErrConflict) {
		t.Fatal("old expected hash", err)
	}
	current, replay, err := refresh(s, hash)
	if err != nil || !replay || current.Discovery.SHA256() != hash {
		t.Fatal("confirmed refresh retry", err)
	}
	checkProof := func(canceled bool) {
		t.Helper()
		for _, digest := range []string{prior, hash} {
			for _, commit := range []bool{false, true} {
				proof, err := unconfirmedRelease(t, ctx, s, commit).CheckpointDiscoveryCancellation(ctx, cert, cp.ID, digest)
				checkRecoveryError(t, "cancellation proof", err, proof)
			}
			proof, err := s.CheckpointDiscoveryCancellation(ctx, cert, cp.ID, digest)
			if err != nil || proof.Canceled != canceled || proof.SourceOperationID != start.OperationID || proof.DiscoverySHA256 != digest {
				t.Fatal("confirmed proof", canceled, err)
			}
		}
	}
	checkProof(false)
	done := checkpointCommitStatus(t, ctx, s, true, cp.Discovery.Source.SuspendOperationID, "canceled", func(store *Store) (CheckpointOperation, bool, error) {
		return store.CancelCheckpointDiscovery(ctx, "operator", execProject, cp.ID, "cancel")
	})
	if done.State != "retired" {
		t.Fatal("did not retire")
	}
	checkProof(true)
	final, err := read(s)
	if err != nil || final.State != "retired" || final.Discovery.SHA256() != hash {
		t.Fatal("terminal read", err)
	}
}
