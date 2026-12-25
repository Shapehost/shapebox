//go:build integration

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

type retainedDisclosureFixture struct {
	pin        retainedDisclosurePin
	local      teardownproof.Installation
	review     teardownAssignmentReview
	approvals  [2][]byte
	enrollment [32]byte
	rows       []audit.Row
}

// The two installations share a synthetic DATA identity. Installer and
// teardown file digests are fixtures. Each disclosure has its own disposable
// database, redeemed ticket, ordinary machine lifecycle and signed handoff.
func completedDisclosureFixture(t *testing.T, name string, data [32]byte) retainedDisclosureFixture {
	t.Helper()
	hash := func(role string) [32]byte { return sha256.Sum256([]byte(name + "/" + role)) }
	digest := func(b [32]byte) string { return hex.EncodeToString(b[:]) }
	installation := teardownInstallationPins{
		PlanFile: hash("installer file"), Intent: hash("intent"), Complete: hash("completion"), DataIdentity: data,
	}
	f, _, pool := assignmentReaderFixture(t)
	node := newEnrolledTeardownNodeWithPins(t, t.Context(), f.Owner, func(string) (*enrolledDirectory, teardownInstallationPins, string) {
		return nil, installation, digest(hash("installer plan"))
	})
	record := completeEnrolledDisclosure(t, node, f.Schema, pool)
	record.pin.plan, record.pin.receipt = digest(hash("teardown plan")), digest(hash("teardown receipt"))
	return record
}

func completeEnrolledDisclosure(t *testing.T, node enrolledTeardownNode, schema string, pool *sql.DB) retainedDisclosureFixture {
	t.Helper()
	ctx := t.Context()
	scope, key := ordinaryEnrolledReview(t, node, schema)
	installation := node.installation
	digest := func(b [32]byte) string { return hex.EncodeToString(b[:]) }
	local := teardownproof.Installation{
		NodeID: node.pin.NodeID, PlanDigest: node.pin.InstallPlanSHA256, PlanFile: digest(installation.PlanFile),
		Intent: digest(installation.Intent), Complete: digest(installation.Complete), DataIdentity: installation.DataIdentity,
	}
	authority, tip, _ := testAssignmentAuthority(t, node.store.db, pool, ctx, scope)
	pins, approve := testExportApprovals(t, node.store.db, scope, tip)
	revision := func(context.Context) (teardownReviewScope, error) { return scope, nil }
	observe := func(ctx context.Context, s teardownReviewScope) (teardownproof.Installation, *teardownInventoryEvidence, error) {
		e, err := node.store.teardownEvidence(ctx, s.Schema, s.Actor, s.NodeID, s.GenerationSHA256, s.QualificationChallengeID)
		return local, e, err
	}
	source := node.pin.installationSource(node.nodes, node.want, scope, revision, observe)
	sign := func(_ context.Context, b []byte) ([]byte, error) { return ed25519.Sign(key, b), nil }
	handoff, err := node.store.reviewAndReleaseTeardownAssignments(ctx, NewStore(pool), authority, pins, source, sign, approve)
	if err != nil || handoff == nil {
		t.Fatal("assignment handoff", err)
	}
	tx, err := pool.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	rows, err := audit.ReadAssignmentRows(ctx, tx, scope.Schema, tip.Seq, tip.Hash)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	_, e, err := observe(ctx, scope)
	if err != nil {
		t.Fatal(err)
	}
	enrollment, err := node.pin.enrollmentDigest(ctx, node.nodes, node.want, scope, e)
	if err != nil || enrollment != scope.Installation.Enrollment {
		t.Fatal("enrollment changed after handoff", err)
	}
	return retainedDisclosureFixture{
		pin:   retainedDisclosurePin{export: pins, successor: handoff.successor.Anchor},
		local: local, review: handoff.revalidation.candidate, approvals: handoff.revalidation.approvals,
		enrollment: enrollment, rows: rows,
	}
}

func TestTeardownRetainedDisclosurePair(t *testing.T) {
	data := sha256.Sum256([]byte("shared synthetic DATA"))
	a := completedDisclosureFixture(t, "first", data)
	b := completedDisclosureFixture(t, "second", data)
	if a.enrollment == b.enrollment || a.local.DataIdentity != b.local.DataIdentity || a.pin.successor.Hash == b.pin.successor.Hash {
		t.Fatal("expected separate enrollments and disclosures for the same DATA identity")
	}
	for i := range a.approvals {
		if a.pin.export.Keys[i] == b.pin.export.Keys[i] || bytes.Equal(a.approvals[i], b.approvals[i]) {
			t.Fatal("expected distinct signed approvals")
		}
	}
	originals := [2]retainedDisclosureFixture{a, b}
	for _, name := range []string{"originals", "swapped records", "swapped approvals", "swapped enrollment", "swapped history", "swapped requests"} {
		t.Run(name, func(t *testing.T) {
			var reads [2]int
			read := func(ctx context.Context, index int) (teardownAssignmentReview, [2][]byte, [32]byte, []audit.Row, error) {
				if ctx.Err() != nil || index < 0 || index >= len(originals) {
					t.Fatal("unexpected disclosure read")
				}
				reads[index]++
				record, other := originals[index], originals[1-index]
				switch name {
				case "swapped records":
					record = other
				case "swapped approvals":
					record.approvals = other.approvals
				case "swapped enrollment":
					record.enrollment = other.enrollment
				case "swapped history":
					record.rows = other.rows
				}
				return record.review, record.approvals, record.enrollment, record.rows, nil
			}
			check := retainedDisclosureReviewer([]retainedDisclosurePin{a.pin, b.pin}, read)
			if check == nil {
				t.Fatal("refused independent disclosure pins")
			}
			for i, entry := range originals {
				if name == "swapped requests" {
					entry = originals[1-i]
				}
				req := teardownproof.RetainedRequest{Index: i, Count: len(originals),
					PlanSHA256: entry.pin.plan, ReceiptSHA256: entry.pin.receipt, Installation: entry.local}
				if got := check(t.Context(), req); got != (name == "originals") {
					t.Fatalf("position %d accepted=%v", i, got)
				}
			}
			want := [2]int{1, 1}
			if name == "swapped requests" {
				want = [2]int{}
			}
			if reads != want {
				t.Fatal("unexpected reads by position", reads)
			}
		})
	}
}

// The isolated child owns both fixture journals. The parent keeps the
// separately authorized SQL disclosures and never sends them to the child.
func TestTeardownEnrolledRetainedPair(t *testing.T) {
	child := jointInventoryChild(t)
	public, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	send, receive, finish := openJointFixture(t, child, "TestTeardownRetainedPairChild", public, "retained-pair")
	var records [2]retainedDisclosureFixture
	var baseline [2]teardownproof.RetainedRequest
	for i := range records {
		f, _, pool := assignmentReaderFixture(t)
		var original teardownproof.Installation
		node := newEnrolledTeardownNodeWithPins(t, t.Context(), f.Owner, func(nodeID string) (*enrolledDirectory, teardownInstallationPins, string) {
			send(nodeID)
			receive(&original)
			return nil, jointInstallationPins(t, original, nodeID), original.PlanDigest
		})
		record := completeEnrolledDisclosure(t, node, f.Schema, pool)
		if record.local != original {
			t.Fatal("installation changed during SQL disclosure", i)
		}
		send(true)
		// The child supplies the verified digests after original observation.
		// No request during the later locked review can change these pins.
		receive(&baseline[i])
		pin := baseline[i]
		if pin.Index != i || pin.Count != len(records) || pin.Installation != original {
			t.Fatal("wrong original fixture position or installation", i)
		}
		record.pin.plan, record.pin.receipt = pin.PlanSHA256, pin.ReceiptSHA256
		records[i] = record
	}
	if records[0].pin.successor.Hash == records[1].pin.successor.Hash {
		t.Fatal("expected independent audit histories")
	}
	pins := []retainedDisclosurePin{records[0].pin, records[1].pin}
	// The three locked traversals exercise full success, refusal at the
	// second position and immediate refusal at the first position. Swap
	// only the SQL history so the remaining evidence still matches.
	for _, refuseAt := range []int{-1, 1, 0} {
		reads := 0
		check := retainedDisclosureReviewer(pins, func(ctx context.Context, index int) (teardownAssignmentReview, [2][]byte, [32]byte, []audit.Row, error) {
			if ctx.Err() != nil || index != reads || index >= len(records) {
				t.Fatal("unexpected disclosure read", index, reads)
			}
			reads++
			record := records[index]
			if index == refuseAt {
				record.rows = records[1-index].rows
			}
			return record.review, record.approvals, record.enrollment, record.rows, nil
		})
		if check == nil {
			t.Fatal("invalid original disclosure pins")
		}
		for i, expected := range baseline {
			var request teardownproof.RetainedRequest
			receive(&request)
			if request != expected {
				t.Fatal("locked request differs from original", i)
			}
			accepted := check(t.Context(), request)
			if accepted != (i != refuseAt) || reads != i+1 {
				t.Fatalf("refuseAt=%d index=%d accepted=%v reads=%d", refuseAt, i, accepted, reads)
			}
			send(accepted)
			if !accepted {
				break
			}
		}
	}
	finish()
}
