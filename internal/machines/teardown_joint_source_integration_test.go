//go:build integration

package machines

import (
	"bytes"
	"context"
	"database/sql"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// The locked Linux reviewer supplies the installation at each startup.
// This fixture independently refreshes the SQL side of that comparison.
// Its simulated witness must not count towards the issuer's challenges.
func jointEnrolledSource(t *testing.T, ctx context.Context, n enrolledTeardownNode, pool *sql.DB, scope *teardownReviewScope, plan teardownproof.Installation, tip teardownAssignmentAnchor, approved **approvedTeardownExport) teardownReviewSource {
	t.Helper()
	authority, baseline, _ := testAssignmentAuthority(t, n.store.db, pool, ctx, *scope)
	if baseline != tip {
		t.Fatal("enrollment witness disagrees with issuer tip")
	}
	authority.Retained = tip
	revision := func(context.Context) (teardownReviewScope, error) { return *scope, nil }
	observe := func(ctx context.Context, expected teardownReviewScope) (teardownproof.Installation, *teardownInventoryEvidence, error) {
		var zero teardownproof.Installation
		head, err := authority.current(ctx)
		if err != nil {
			return zero, nil, err
		}
		tx, err := pool.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
		if err != nil {
			return zero, nil, err
		}
		defer tx.Rollback()
		rows, err := audit.ReadAssignmentRows(ctx, tx, expected.Schema, tip.Seq, tip.Hash)
		if err != nil || len(rows) == 0 || int64(len(rows)) != head.Seq || !bytes.Equal(rows[len(rows)-1].RowHash, head.Hash[:]) {
			return zero, nil, ErrConflict
		}
		if err = tx.Commit(); err != nil {
			return zero, nil, err
		}

		// Once the approved append is witnessed, never return to its
		// predecessor or accept a different successor at the same height.
		var successor *approvedTeardownExport
		if head != tip {
			successor = *approved
			if successor == nil || !successor.matches(rows) || authority.Retained != tip && authority.Retained != head {
				return zero, nil, ErrConflict
			}
			authority.Retained = head
		}
		evidence, err := n.store.teardownEvidenceAt(ctx, expected, head, successor)
		if err != nil || !n.pin.matchesColdPairs(head, rows, evidence) {
			return zero, nil, ErrConflict
		}
		if again, err := authority.current(ctx); err != nil || again != head {
			return zero, nil, ErrConflict
		}
		return plan, evidence, nil
	}
	return n.pin.installationSource(n.nodes, n.want, *scope, revision, observe)
}
