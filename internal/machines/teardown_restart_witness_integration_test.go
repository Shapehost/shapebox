//go:build integration && unix

package machines

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"testing"
	"time"
)

const processInventoryBridge = true

// SQL belongs to the fixture coordinator. Each challenge starts a fresh
// witness with a detached snapshot and a separately retained pin. The
// issuer never sees the snapshot and the coordinator never loads the seed.
func restartExportWitness(t *testing.T, owner, pool *sql.DB, ctx context.Context, scope teardownReviewScope, review func(teardownAssignmentAnchor) teardownAssignmentReview) (teardownAssignmentAuthority, teardownExportPins, teardownExportApprover, func(), map[[32]byte]bool) {
	t.Helper()
	_, tip := testAssignmentHeads(t, owner, ctx, scope)
	pins, freeze, approve := detachedExportApprovals(t, owner, pool, scope, tip, review, -1)
	var approved *approvedTeardownExport
	authorize := func(step context.Context, msg []byte) ([2][]byte, error) {
		sigs, err := approve(step, msg)
		if err != nil || approved != nil {
			return [2][]byte{}, ErrConflict
		}
		approved, err = pins.verify(review(tip), sigs)
		return sigs, err
	}
	authority, seen := restartSnapshotWitness(t, owner, pool, ctx, scope, tip, &approved)
	return authority, pins, authorize, freeze, seen
}

// Each observer starts before approval, with its own seed and replay ledger.
// The coordinator may publish only the exact approved successor.
func restartSnapshotWitness(t *testing.T, owner, pool *sql.DB, ctx context.Context, scope teardownReviewScope, tip teardownAssignmentAnchor, approval **approvedTeardownExport) (teardownAssignmentAuthority, map[[32]byte]bool) {
	t.Helper()
	setup, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	retained, currentTip := testAssignmentHeads(t, owner, setup, scope)
	if currentTip != tip || approval == nil || *approval != nil {
		t.Fatal("unexpected witness baseline")
	}
	key, fetch, provision, _ := newAssignmentChild(t, setup)
	execution, secret, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	clear(secret)
	publish := func(step context.Context, prior, head teardownAssignmentAnchor, approved *approvedTeardownExport) {
		t.Helper()
		rows, err := coldInstallationRows(step, pool, scope, head, approved)
		if err != nil {
			t.Fatal("read witness history", err)
		}
		raw, err := encodeAssignmentSnapshot(step, head, rows)
		if err != nil {
			t.Fatal("encode witness history", err)
		}
		defer clear(raw)
		provision(step, prior, head, scope.Key, [32]byte(execution), raw)
	}
	publish(setup, retained, tip, nil)
	seen := make(map[[32]byte]bool)
	current := tip
	authority := teardownAssignmentAuthority{Retained: retained, Witness: key[:]}
	authority.Fetch = func(step context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
		t.Helper()
		if node != scope.NodeID || nonce == [32]byte{} || seen[nonce] || pool.Stats().InUse != 0 || owner.Stats().InUse != 0 {
			t.Fatal("unexpected restart challenge")
		}
		seen[nonce] = true
		first, head := testAssignmentHeads(t, owner, step, scope)
		if first != retained {
			t.Fatal("changed retained row")
		}
		if head != current {
			approved := *approval
			if current != tip || approved == nil || !exactColdSuccessor(tip, head) {
				t.Fatal("unexpected witness transition")
			}
			publish(step, tip, head, approved)
			current = head
		}
		got, sig, err := fetch(step, node, nonce)
		if err != nil || got != current {
			t.Fatal("wrong witness phase", err)
		}
		return got, sig, nil
	}
	return authority, seen
}
