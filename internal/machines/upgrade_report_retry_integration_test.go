//go:build integration

package machines

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/shapehost/shapebox/internal/enrollment"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Seed retained outcomes directly. A retry compares an existing report and
// cannot establish first acceptance, even for an issued, signed grant.
func TestUpgradeCompletedReportRetry(t *testing.T) {
	db, ctx, actor, pin, signer, p := upgradeAppendFixture(t)
	leaf := deliveryCert(t, db, ctx, p.NodeID)
	other := deliveryCert(t, db, ctx, "node-a")
	issue := func() string {
		t.Helper()
		p.ID = fmt.Sprintf("%032x", pin.Sequence+1)
		signed, err := signer.SignUpgrade(p)
		if err != nil {
			t.Fatal(err)
		}
		lock, err := lockUpgradeMaintenance(ctx, upgradeMaintenanceTx(t, db, ctx), actor, p.NodeID)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := lock.appendUpgrade(ctx, pin, "retry-"+p.ID, upgradeRetryDigest(t, pin.InstallSHA256, p), signed, p.ExpiresAt)
		if err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRowContext(ctx, `SELECT sequence, canonical_bytes, encode(head_sha256,'hex') FROM node_upgrade_heads WHERE node_id=$1`, p.NodeID).Scan(&pin.Sequence, &pin.CanonicalBytes, &pin.HeadSHA256); err != nil {
			t.Fatal(err)
		}
		return upgradeHistoryHash(wire)
	}
	receipt := func(auth, from string) (upgradeReportRetry, []byte) {
		t.Helper()
		plan := upgradeHistoryHash([]byte("plan-" + auth))
		raw, err := json.Marshal(upgradegrant.JournalReceipt{
			Binding: upgradegrant.ReplayBinding{FromReceiptSHA256: from, PlanSHA256: plan, AuthorizationSHA256: auth},
			Stages:  upgradegrant.CompletedStages(), LastStageSHA256: upgradeHistoryHash([]byte("last-" + auth)), Outcome: "completed",
		})
		if err != nil {
			t.Fatal(err)
		}
		return upgradeReportRetry{Authorization: auth, Plan: plan, Receipt: upgradeHistoryHash(raw), Outcome: "completed"}, raw
	}
	record := func(raw []byte) {
		t.Helper()
		var seq int
		if err := db.QueryRowContext(ctx, `UPDATE node_upgrade_outcomes SET reported_at=clock_timestamp(),
 receipt=$2, report_sha256=sha256($2::bytea), authorization_state=CASE WHEN voided_at IS NULL THEN 'open' ELSE 'voided' END
 WHERE sequence=$1 RETURNING sequence`, pin.Sequence, raw).Scan(&seq); err != nil || seq != pin.Sequence {
			t.Fatal("seed retained receipt", err)
		}
	}
	match := func(r upgradeReportRetry) error {
		return matchCompletedUpgradeRetry(ctx, db, p.NodeID, leaf, pin.InstallSHA256, pin.PublicKey, r)
	}
	unused := issue()
	open, raw := receipt(issue(), pin.InstallSHA256)
	t.Run("unreported", func(t *testing.T) {
		if err := match(open); !errors.Is(err, ErrConflict) {
			t.Fatal("matched before report", err)
		}
	})
	record(raw)
	voided, second := receipt(issue(), open.Receipt)
	if _, err := db.ExecContext(ctx, `UPDATE node_upgrade_outcomes SET voided_at=clock_timestamp(), void_reason='placement' WHERE sequence=$1`, pin.Sequence); err != nil {
		t.Fatal(err)
	}
	record(second)
	// The receipt digest is valid for this row, but the bytes belong to
	// another authorization. Matching only the projected hashes is unsafe.
	swapped := open
	swapped.Authorization = issue()
	record(raw)
	before := auditCount(t, ctx, db)
	t.Run("duplicate", func(t *testing.T) {
		start := make(chan struct{})
		done := make(chan error, 2)
		for range 2 {
			go func() {
				<-start
				done <- match(open)
			}()
		}
		close(start)
		for range 2 {
			if err := <-done; err != nil {
				t.Error("duplicate retry", err)
			}
		}
	})
	t.Run("voided", func(t *testing.T) {
		if err := match(voided); err != nil {
			t.Fatal("retained voided report", err)
		}
	})
	t.Run("different_node", func(t *testing.T) {
		if err := matchCompletedUpgradeRetry(ctx, db, p.NodeID, other, pin.InstallSHA256, pin.PublicKey, open); !errors.Is(err, ErrConflict) {
			t.Fatal("different enrolled node", err)
		}
	})
	t.Run("reinstall", func(t *testing.T) {
		if err := matchCompletedUpgradeRetry(ctx, db, p.NodeID, leaf, upgradeHistoryHash([]byte("other")), pin.PublicKey, open); !errors.Is(err, ErrConflict) {
			t.Fatal("different installation", err)
		}
	})
	t.Run("different_key", func(t *testing.T) {
		key, err := executiongrant.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		otherSigner, err := executiongrant.NewSigner(key)
		if err != nil {
			t.Fatal(err)
		}
		if err := matchCompletedUpgradeRetry(ctx, db, p.NodeID, leaf, pin.InstallSHA256, otherSigner.PublicKey(), open); !errors.Is(err, ErrConflict) {
			t.Fatal("different issuer", err)
		}
	})
	for name, change := range map[string]func(*upgradeReportRetry){
		"unused_grant":        func(r *upgradeReportRetry) { r.Authorization = unused },
		"plan":                func(r *upgradeReportRetry) { r.Plan = voided.Plan },
		"receipt":             func(r *upgradeReportRetry) { r.Receipt = voided.Receipt },
		"outcome":             func(r *upgradeReportRetry) { r.Outcome = "rolled_back" },
		"substituted_binding": func(r *upgradeReportRetry) { *r = swapped },
	} {
		t.Run(name, func(t *testing.T) {
			bad := open
			change(&bad)
			want := ErrConflict
			if name == "outcome" {
				want = ErrInvalid
			}
			if err := match(bad); !errors.Is(err, want) {
				t.Fatalf("got %v, want %v", err, want)
			}
		})
	}
	t.Run("cancelled", func(t *testing.T) {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if err := matchCompletedUpgradeRetry(cancelled, db, p.NodeID, leaf, pin.InstallSHA256, pin.PublicKey, open); !errors.Is(err, context.Canceled) {
			t.Fatal("cancelled retry", err)
		}
	})
	t.Run("retired_certificate", func(t *testing.T) {
		if _, err := db.ExecContext(ctx, `UPDATE node_certificates SET status='retired' WHERE node_id=$1`, p.NodeID); err != nil {
			t.Fatal(err)
		}
		if err := match(open); !errors.Is(err, enrollment.ErrUnauthorized) {
			t.Fatal("retired certificate", err)
		}
	})
	unchanged(t, ctx, db, before, "completed report retry")
	var intact bool
	if err := db.QueryRowContext(ctx, `SELECT count(*)=4 AND count(reported_at)=3 AND
 bool_and(CASE sequence WHEN 1 THEN reported_at IS NULL WHEN 3 THEN void_reason='placement' AND
 authorization_state='voided' AND receipt=$2 ELSE authorization_state='open' AND receipt=$1 END)
 FROM node_upgrade_outcomes`, raw, second).Scan(&intact); err != nil || !intact {
		t.Fatal("retained outcomes changed", err)
	}
}
