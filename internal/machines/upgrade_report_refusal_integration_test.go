//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Compare the entire visible state, including sibling outcomes, qualification
// and the audit chain head. Never print the fixture rows on failure.
func (f *upgradeSettlementCase) settlementSnapshot(t *testing.T) string {
	t.Helper()
	var state string
	err := f.db.QueryRowContext(f.ctx, `SELECT jsonb_build_array(
 to_jsonb(n), to_jsonb(c), to_jsonb(h), to_jsonb(a),
 (SELECT count(*) FROM audit_events),
 (SELECT jsonb_agg(o ORDER BY o.sequence) FROM node_upgrade_outcomes o WHERE o.node_id=n.id))::text
 FROM nodes n JOIN node_capacities c ON c.node_id=n.id
 JOIN node_upgrade_heads h ON h.node_id=n.id CROSS JOIN audit_chain_head a
 WHERE n.id=$1`, f.node).Scan(&state)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestUpgradeSettlementRefusal(t *testing.T) {
	t.Run("completion", func(t *testing.T) {
		f := upgradeSettlementFixture(t)
		before := f.settlementSnapshot(t)
		var grant upgradegrant.Envelope
		if err := json.Unmarshal(f.review.Envelope, &grant); err != nil {
			t.Fatal(err)
		}
		other := upgradeHistoryHash([]byte("other"))
		for _, tc := range []struct {
			name   string
			change func(*upgradegrant.JournalReceipt)
			want   error
		}{
			{"compact", func(r *upgradegrant.JournalReceipt) { r.Completion = nil }, ErrInvalid},
			{"incomplete", func(r *upgradegrant.JournalReceipt) { r.Completion.Files = nil }, ErrInvalid},
			{"manifest", func(r *upgradegrant.JournalReceipt) { r.Completion.ToManifestSHA256 = other }, ErrConflict},
			{"source", func(r *upgradegrant.JournalReceipt) { r.Completion.FromGenerationSHA256 = other }, ErrConflict},
			{"target", func(r *upgradegrant.JournalReceipt) { r.Completion.ToGenerationSHA256 = other }, ErrConflict},
			{"binary", func(r *upgradegrant.JournalReceipt) {
				file := &r.Completion.Files[len(r.Completion.Files)-1]
				file.SHA256, file.Path = other, "/opt/shapebox-services/releases/"+other+"/node-agent"
			}, ErrConflict},
			{"before_issue", func(r *upgradegrant.JournalReceipt) {
				r.Completion.StageTimes[0] = grant.Payload.IssuedAt.Add(-time.Nanosecond)
			}, ErrConflict},
			{"at_expiry", func(r *upgradegrant.JournalReceipt) {
				for i := range r.Completion.StageTimes {
					r.Completion.StageTimes[i] = grant.Payload.ExpiresAt
				}
			}, ErrConflict},
			{"after_heartbeat", func(r *upgradegrant.JournalReceipt) {
				times := r.Completion.StageTimes
				times[len(times)-1] = grant.Payload.ExpiresAt
			}, ErrConflict},
		} {
			t.Run(tc.name, func(t *testing.T) {
				review := f.review
				var receipt upgradegrant.JournalReceipt
				if err := json.Unmarshal(review.Receipt, &receipt); err != nil {
					t.Fatal(err)
				}
				tc.change(&receipt)
				raw, err := json.Marshal(receipt)
				if err != nil {
					t.Fatal(err)
				}
				review.Receipt, review.Report.Receipt = raw, upgradeHistoryHash(raw)
				if err := settleCompletedUpgrade(f.ctx, f.db, f.leaf, review); !errors.Is(err, tc.want) {
					t.Fatalf("got %v, want %v", err, tc.want)
				}
				if f.settlementSnapshot(t) != before {
					t.Fatal("refusal changed retained state")
				}
			})
		}
	})
	t.Run("review_bounds", func(t *testing.T) {
		f := upgradeSettlementFixture(t)
		before := f.settlementSnapshot(t)
		for name, change := range map[string]func(*upgradeCompletionReview){
			"expired":      func(r *upgradeCompletionReview) { r.ReviewUntil = time.Now().Add(-time.Second) },
			"overlong":     func(r *upgradeCompletionReview) { r.ReviewUntil = time.Now().Add(time.Minute) },
			"heartbeat":    func(r *upgradeCompletionReview) { r.LastSequence++ },
			"generation":   func(r *upgradeCompletionReview) { r.Generation = upgradeHistoryHash([]byte("other")) },
			"issuer_bytes": func(r *upgradeCompletionReview) { r.Head.CanonicalBytes++ },
			"installation": func(r *upgradeCompletionReview) { r.Head.InstallSHA256 = upgradeHistoryHash([]byte("reinstall")) },
		} {
			t.Run(name, func(t *testing.T) {
				r := f.review
				change(&r)
				if err := settleCompletedUpgrade(f.ctx, f.db, f.leaf, r); !errors.Is(err, ErrConflict) {
					t.Fatal("expected review conflict", err)
				}
				if f.settlementSnapshot(t) != before {
					t.Fatal("failed review changed state")
				}
			})
		}
	})
	t.Run("audit_rollback", func(t *testing.T) {
		f := upgradeSettlementFixture(t)
		if _, err := f.db.ExecContext(f.ctx, `ALTER TABLE audit_events ADD CONSTRAINT refuse_upgrade_report
 CHECK (action <> 'node.upgrade.reported') NOT VALID`); err != nil {
			t.Fatal(err)
		}
		before := f.settlementSnapshot(t)
		var pg *pgconn.PgError
		if err := f.settle(); !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "refuse_upgrade_report" {
			t.Fatal("expected failure writing the report audit event", err)
		}
		if f.settlementSnapshot(t) != before {
			t.Fatal("audit refusal left partial settlement")
		}
		if _, err := f.db.ExecContext(f.ctx, "ALTER TABLE audit_events DROP CONSTRAINT refuse_upgrade_report"); err != nil {
			t.Fatal(err)
		}
		if err := f.settle(); err != nil {
			t.Fatal("valid settlement after rollback", err)
		}
		if err := matchCompletedUpgradeRetry(f.ctx, f.db, f.node, f.leaf, f.review.Head.InstallSHA256, f.review.Head.PublicKey, f.review.Report); err != nil {
			t.Fatal("missing committed report after rollback and retry", err)
		}
	})
	t.Run("head_drift", func(t *testing.T) {
		f := upgradeSettlementFixture(t)
		// Move the real issuer head while the original report is in flight.
		f.issue(t)
		before := f.settlementSnapshot(t)
		if err := f.settle(); !errors.Is(err, ErrConflict) {
			t.Fatal("stale review after another issuance", err)
		}
		if f.settlementSnapshot(t) != before {
			t.Fatal("stale review changed settlement state")
		}
	})
	t.Run("credentials", func(t *testing.T) {
		f := upgradeSettlementFixture(t)
		other := deliveryCert(t, f.db, f.ctx, "node-a")
		before := f.settlementSnapshot(t)
		r := f.review
		r.Fingerprint = upgradeHistoryHash(other.Raw)
		if err := settleCompletedUpgrade(f.ctx, f.db, f.leaf, r); !errors.Is(err, ErrInvalid) {
			t.Fatal("review fingerprint did not match peer", err)
		}
		if err := settleCompletedUpgrade(f.ctx, f.db, other, r); !errors.Is(err, ErrConflict) {
			t.Fatal("peer enrolled to a different node", err)
		}
		if f.settlementSnapshot(t) != before {
			t.Fatal("wrong peer changed settlement state")
		}
		if _, err := f.db.ExecContext(f.ctx, "UPDATE node_certificates SET status='retired' WHERE node_id=$1", f.node); err != nil {
			t.Fatal(err)
		}
		before = f.settlementSnapshot(t)
		if err := f.settle(); !errors.Is(err, enrollment.ErrUnauthorized) {
			t.Fatal("retired credential", err)
		}
		if f.settlementSnapshot(t) != before {
			t.Fatal("retired credential changed settlement state")
		}
	})
}
