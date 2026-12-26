//go:build integration && unix

package machines

import (
	"context"
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

// The first observation ends at acceptance of a delete. The successor
// extends that same history with the node's completion receipt.
func assignmentIsolationHistory(t *testing.T) (before, after teardownAssignmentAnchor, rows []audit.Row) {
	t.Helper()
	after, rows, _, _ = assignmentAuthorityFixture(t)
	if len(rows) != 3 || rows[1].Action != "machine.delete" || rows[1].Outcome != "accepted" ||
		rows[2].Action != "machine.delete" || rows[2].Outcome != "succeeded" || rows[1].OperationID != rows[2].OperationID {
		t.Fatal("expected a delete followed by its completion")
	}
	before = after
	before.Seq, before.Hash = rows[1].Seq, [32]byte(rows[1].RowHash)
	return before, after, rows
}

func TestAssignmentSuccessorHandoff(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	before, after, rows := assignmentIsolationHistory(t)
	_, fetch, provision, fault := newAssignmentChild(t, ctx)
	publish := func(latest teardownAssignmentAnchor) {
		t.Helper()
		raw, err := encodeAssignmentSnapshot(ctx, latest, rows[:latest.Seq])
		if err != nil {
			t.Fatal(err)
		}
		provision(ctx, before, latest, [32]byte{1}, [32]byte{2}, raw)
	}
	accept := func(nonce [32]byte, want teardownAssignmentAnchor) {
		t.Helper()
		head, sig, err := fetch(ctx, before.NodeID, nonce)
		if err != nil || head != want || len(sig) != ed25519.SignatureSize {
			t.Fatal("wrong signed assignment observation", err)
		}
	}
	refuse := func(mode string, nonce [32]byte) {
		t.Helper()
		fault(mode)
		head, sig, err := fetch(ctx, before.NodeID, nonce)
		if err != ErrConflict || head != (teardownAssignmentAnchor{}) || sig != nil {
			t.Fatal("unexpected response", mode, err)
		}
	}

	first, next := [32]byte{1}, [32]byte{2}
	publish(before)
	accept(first, before)
	publish(after)
	// A restored snapshot fails before nonce reservation. Prove that
	// boundary by sending the identical challenge to the current snapshot.
	refuse("stale_phase", next)
	accept(next, after)
	// Both successful reservations survive the next process restart.
	refuse("replay", first)
	refuse("replay", next)
	accept([32]byte{3}, after)
}
