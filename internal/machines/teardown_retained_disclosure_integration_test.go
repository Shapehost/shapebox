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
	ctx := t.Context()
	hash := func(role string) [32]byte { return sha256.Sum256([]byte(name + "/" + role)) }
	digest := func(b [32]byte) string { return hex.EncodeToString(b[:]) }
	installation := teardownInstallationPins{
		PlanFile: hash("installer file"), Intent: hash("intent"), Complete: hash("completion"), DataIdentity: data,
	}
	f, _, pool := assignmentReaderFixture(t)
	node := newEnrolledTeardownNodeWithPins(t, ctx, f.Owner, "", installation, digest(hash("installer plan")))
	scope, key := ordinaryEnrolledReview(t, node, f.Schema)
	local := teardownproof.Installation{
		NodeID: node.pin.NodeID, PlanDigest: node.pin.InstallPlanSHA256, PlanFile: digest(installation.PlanFile),
		Intent: digest(installation.Intent), Complete: digest(installation.Complete), DataIdentity: data,
	}
	authority, tip, _ := testAssignmentAuthority(t, f.Owner, pool, ctx, scope)
	pins, approve := testExportApprovals(t, f.Owner, scope, tip)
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
		pin: retainedDisclosurePin{plan: digest(hash("teardown plan")), receipt: digest(hash("teardown receipt")),
			export: pins, successor: handoff.successor.Anchor},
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
