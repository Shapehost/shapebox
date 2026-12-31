//go:build integration

package machines

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeLiveReport(t *testing.T) {
	for _, name := range []string{
		"settle_and_retry", "duplicate", "refused", "stale", "inventory_drift", "superseded",
		"canceled", "audit_failure", "retry_before_settlement", "unused", "wrong_bytes",
		"lost_observation", "postcheck_refused", "postcommit_cancel", "double_commit",
	} {
		t.Run(name, func(t *testing.T) {
			f := upgradeSettlementWithValidity(t, 20*time.Minute)
			r := f.review
			seq := r.LastSequence + 1
			// Deliberately preserve a different order and spacing than JSONB.
			body := `{ "outcome": "completed", "receipt_sha256":"` + r.Report.Receipt +
				`", "plan_sha256":"` + r.Report.Plan + `","authorization_sha256":"` + r.Report.Authorization + `" }`
			caps := `{"host_generation_sha256":"` + r.Generation + `","service_upgrade":` + body + `}`
			raw := []byte(caps)
			step, cancel := context.WithCancel(f.ctx)
			defer cancel()
			latest := seq
			calls := 0
			check := func(sequence int64, reported bool) {
				t.Helper()
				var ok bool
				err := f.db.QueryRowContext(f.ctx, `SELECT n.last_sequence=$2 AND n.last_heartbeat_at IS NOT NULL
 AND (o.reported_at IS NOT NULL)=$3 AND (CASE WHEN $3 THEN o.receipt=$4 ELSE o.receipt IS NULL END)
 AND (SELECT count(*) FROM audit_events WHERE action='node.upgrade.reported' AND target_id=$1)=CASE WHEN $3 THEN 1 ELSE 0 END
 FROM nodes n JOIN node_upgrade_outcomes o ON n.id=o.node_id WHERE n.id=$1 AND o.sequence=1`, f.node, sequence, reported, r.Receipt).Scan(&ok)
				if err != nil || !ok {
					t.Fatal("unexpected heartbeat, retained receipt or report event count", err)
				}
			}
			var retained upgradeReportCommit
			review := func(ctx context.Context, n enrollment.Node, exact []byte, commit upgradeReportCommit) error {
				calls++
				if ctx.Err() != nil || n.ID != f.node || n.Sequence != seq || n.LastHeartbeat == nil || string(exact) != body {
					t.Fatal("review did not receive the accepted heartbeat and original report")
				}
				digest := upgradeHistoryHash(exact)
				locked, unlock := context.WithCancel(ctx)
				defer unlock()
				switch name {
				case "refused":
					return ErrConflict
				case "unused":
					retained = commit
					return nil
				case "wrong_bytes":
					// Same four values, different original bytes.
					digest = upgradeHistoryHash([]byte(strings.Replace(body, "{ ", "{", 1)))
				case "lost_observation":
					unlock()
				case "canceled":
					cancel()
				case "superseded":
					latest++
					if _, err := enrollment.NewStore(f.db, nil).Heartbeat(ctx, f.leaf, latest, raw); err != nil {
						t.Fatal(err)
					}
				case "audit_failure":
					if _, err := f.db.ExecContext(ctx, `ALTER TABLE audit_events ADD CONSTRAINT refuse_live_report CHECK (action <> 'node.upgrade.reported') NOT VALID`); err != nil {
						t.Fatal(err)
					}
				case "inventory_drift":
					if _, err := f.db.ExecContext(ctx, `UPDATE nodes SET capabilities=capabilities || '{"changed":true}'::jsonb WHERE id=$1`, f.node); err != nil {
						t.Fatal(err)
					}
				}
				// The reviewer may reuse its view without changing the request.
				clear(n.Capabilities)
				*n.LastHeartbeat = time.Time{}
				clear(exact)
				r.LastSequence = n.Sequence
				err := commit(locked, digest, r)
				if name == "audit_failure" {
					if err == nil {
						t.Fatal("storage did not refuse the audit failure")
					}
					return nil // Cannot mask the storage error.
				}
				if err != nil {
					return err
				}
				// The receipt and audit event must already be visible through
				// another transaction before the review releases its locks.
				check(seq, true)
				switch name {
				case "postcheck_refused":
					return ErrConflict
				case "postcommit_cancel":
					cancel()
				case "double_commit":
					if err := commit(locked, digest, r); !errors.Is(err, ErrConflict) {
						t.Fatal("second settlement allowed", err)
					}
				}
				return nil
			}
			wantCalls := 1
			switch name {
			case "duplicate":
				// A duplicate cannot consume the sequence or trigger review.
				before := f.settlementSnapshot(t)
				duplicate := []byte(`{"service_upgrade":null,` + caps[1:])
				n, ack, err := acceptUpgradeReport(step, f.db, f.leaf, seq, duplicate, r.Head.InstallSHA256, r.Head.PublicKey, review)
				if !errors.Is(err, enrollment.ErrInvalid) || n.ID != "" || ack != (upgradegrant.SettlementAck{}) ||
					calls != 0 || f.settlementSnapshot(t) != before {
					t.Fatal("duplicate heartbeat changed state or reached review", err)
				}
				// Retry the original report below at the same sequence.
			case "stale":
				f.heartbeat(t, r.Generation)
				wantCalls = 0
			case "retry_before_settlement":
				review = nil
				wantCalls = 0
			}
			n, ack, err := acceptUpgradeReport(step, f.db, f.leaf, seq, raw, r.Head.InstallSHA256, r.Head.PublicKey, review)
			if calls != wantCalls {
				t.Fatal("unexpected installation review count", calls)
			}
			if name == "stale" {
				if !errors.Is(err, enrollment.ErrStaleSequence) || n.ID != "" {
					t.Fatal("stale heartbeat accepted", err)
				}
			} else if n.ID != f.node || n.Sequence != seq || n.LastHeartbeat == nil || n.LastHeartbeat.IsZero() || len(n.Capabilities) == 0 || n.Capabilities[0] != '{' {
				t.Fatal("ordinary heartbeat lost", err)
			}
			if name == "unused" {
				if retained == nil || !errors.Is(retained(f.ctx, upgradeHistoryHash([]byte(body)), r), ErrConflict) {
					t.Fatal("retained continuation survived review")
				}
			}
			uncertain := name == "postcheck_refused" || name == "postcommit_cancel" || name == "double_commit"
			if !uncertain && name != "settle_and_retry" && name != "duplicate" {
				if err == nil || ack != (upgradegrant.SettlementAck{}) {
					t.Fatal("unsettled report acknowledged", err)
				}
				if (name == "canceled" || name == "lost_observation") && !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				if name == "audit_failure" && !errors.Is(err, errUpgradeReportUnconfirmed) {
					t.Fatal("lost commit failure", err)
				}
				if name == "superseded" && !errors.Is(err, ErrConflict) {
					t.Fatal(err)
				}
				check(latest, false)
				return
			}
			want := upgradegrant.SettlementAck{Node: f.node, Report: upgradegrant.Terminal(r.Report)}
			if uncertain {
				if !errors.Is(err, errUpgradeReportUnconfirmed) || ack != (upgradegrant.SettlementAck{}) {
					t.Fatal("uncertain settlement acknowledged", err)
				}
			} else if err != nil || ack != want {
				t.Fatal("missing completion acknowledgement", err)
			}
			check(seq, true)
			// Simulate a lost reply. The fresh heartbeat requires no new
			// installation review and must not emit a second report event.
			next, again, err := acceptUpgradeReport(f.ctx, f.db, f.leaf, seq+1, []byte(caps), r.Head.InstallSHA256, r.Head.PublicKey, nil)
			if err != nil || again != want || next.ID != f.node || next.Sequence != seq+1 {
				t.Fatal("lost response retry did not return the original acknowledgement", err)
			}
			check(seq+1, true)
			changed := strings.Replace(caps, r.Report.Plan, upgradeHistoryHash([]byte("other plan")), 1)
			latestNode, conflict, err := acceptUpgradeReport(f.ctx, f.db, f.leaf, seq+2, []byte(changed), r.Head.InstallSHA256, r.Head.PublicKey, nil)
			if !errors.Is(err, ErrConflict) || conflict != (upgradegrant.SettlementAck{}) || latestNode.Sequence != seq+2 {
				t.Fatal("conflicting retry", err)
			}
			check(seq+2, true)
			auditChainVerifies(t, f.ctx, f.db)
		})
	}
}

func TestUpgradeSettlementReadbackInventory(t *testing.T) {
	f := upgradeSettlementFixture(t)
	if err := f.settle(); err != nil {
		t.Fatal(err)
	}
	r := f.review
	reader, err := NewStore(f.db).NewUpgradeSettlementReader(f.node, r.Head.InstallSHA256, r.Head.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	nodes := enrollment.NewStore(f.db, nil)
	seq := r.LastSequence + 1
	n, err := nodes.Heartbeat(f.ctx, f.leaf, seq, r.Capabilities)
	if err != nil {
		t.Fatal(err)
	}
	before := f.settlementSnapshot(t)
	ack, err := reader.Confirm(f.ctx, f.leaf, n, seq, r.Capabilities)
	if err != nil || !ack.Matches(f.node, upgradegrant.Terminal(r.Report)) {
		t.Fatal("retained receipt not found", err)
	}
	refuse := func(ctx context.Context, node enrollment.Node, raw []byte) {
		t.Helper()
		if ack, err := reader.Confirm(ctx, f.leaf, node, seq, raw); err == nil || ack != (upgradegrant.SettlementAck{}) {
			t.Fatal("unconfirmed inventory acknowledged", err)
		}
	}
	canceled, stop := context.WithCancel(f.ctx)
	stop()
	refuse(canceled, n, r.Capabilities)
	wrong := n
	at := n.LastHeartbeat.Add(time.Microsecond)
	wrong.LastHeartbeat = &at
	refuse(f.ctx, wrong, r.Capabilities)
	// JSONB would collapse the first report. Use the actual request bytes.
	refuse(f.ctx, n, []byte(`{"service_upgrade":null,`+string(r.Capabilities[1:])))
	refuse(f.ctx, n, []byte(`{"extra":true,`+string(r.Capabilities[1:])))
	if f.settlementSnapshot(t) != before {
		t.Fatal("readback changed stored state")
	}
	if _, err := nodes.Heartbeat(f.ctx, f.leaf, seq+1, r.Capabilities); err != nil {
		t.Fatal(err)
	}
	refuse(f.ctx, n, r.Capabilities)
}
