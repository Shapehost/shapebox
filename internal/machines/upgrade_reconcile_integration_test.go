//go:build integration

package machines

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestUpgradeReconcileRestore(t *testing.T) {
	db, ctx, actor, pin, signer, p := upgradeAppendFixture(t)
	node := p.NodeID
	j := upgradeRestoreJournal{node, pin.InstallSHA256, pin.InstallSHA256, true, []upgradeRestoreAttempt{}}
	check := func(want upgradeRestoreCounts) {
		t.Helper()
		got, err := reconcileUpgradeRestore(ctx, db, node, pin, j)
		if got != want || err != nil {
			t.Fatalf("got %+v, %v, want %+v", got, err, want)
		}
	}
	refuse := func(head upgradeAppendHead, journal upgradeRestoreJournal) {
		t.Helper()
		got, err := reconcileUpgradeRestore(ctx, db, node, head, journal)
		if !errors.Is(err, ErrConflict) || got != (upgradeRestoreCounts{}) {
			t.Fatal("unsafe restore projection", got, err)
		}
	}
	check(upgradeRestoreCounts{})
	initial := pin
	for i := 1; i <= 3; i++ {
		p.ID = fmt.Sprintf("%032x", i)
		key := fmt.Sprintf("restore-%d", i)
		p.ExpiresAt = p.IssuedAt.Add(20 * time.Minute)
		if i == 1 {
			p.ExpiresAt = p.IssuedAt.Add(2 * time.Second)
		}
		signed, err := signer.SignUpgrade(p)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := upgradeEnvelopeRequestDigest(p, pin.InstallSHA256)
		if err != nil {
			t.Fatal(err)
		}
		lock, err := lockUpgradeMaintenance(ctx, upgradeMaintenanceTx(t, db, ctx), actor, node)
		if err != nil {
			t.Fatal(err)
		}
		if err := lock.lockTargetPolicy(ctx, p.PolicyID, p.Artifacts); err != nil {
			t.Fatal(err)
		}
		wire, err := lock.appendUpgrade(ctx, pin, key, digest, signed, signed.Payload.ExpiresAt)
		if err != nil {
			t.Fatal(err)
		}
		entry, err := json.Marshal(upgradeHistoryEntry{i, pin.HeadSHA256, actor, upgradeHistoryHash([]byte(key)), wire})
		if err != nil {
			t.Fatal(err)
		}
		pin.Sequence++
		pin.CanonicalBytes += len(entry)
		pin.HeadSHA256 = upgradeHistoryHash(entry)
		if i == 2 {
			j.HeadSHA256 = upgradeHistoryHash([]byte("receipt"))
			j.Attempts = append(j.Attempts, upgradeRestoreAttempt{p.ID, upgradeHistoryHash(wire), pin.InstallSHA256, j.HeadSHA256})
		}
	}
	before := auditCount(t, ctx, db)
	check(upgradeRestoreCounts{Unreported: 3, ConsumedUnreported: 1})
	refuse(initial, upgradeRestoreJournal{node, pin.InstallSHA256, pin.InstallSHA256, true, []upgradeRestoreAttempt{}})
	bad := pin
	bad.CanonicalBytes++
	refuse(bad, j)
	bad = pin
	bad.HeadSHA256 = upgradeHistoryHash(nil)
	refuse(bad, j)
	bad = pin
	bad.PublicKey = ""
	refuse(bad, j)
	j.Attempts[0].GrantID = strings.Repeat("f", 32)
	refuse(pin, j)
	j.Attempts[0].GrantID = fmt.Sprintf("%032x", 2)
	original := j.Attempts[0].EnvelopeSHA256
	j.Attempts[0].EnvelopeSHA256 = upgradeHistoryHash(nil)
	refuse(pin, j)
	j.Attempts[0].EnvelopeSHA256 = original
	unchanged(t, ctx, db, before, "initial read-only reconciliation")
	if _, err := db.ExecContext(ctx, `SELECT pg_sleep(GREATEST(0,extract(epoch FROM expires_at-clock_timestamp()))) FROM node_service_upgrades WHERE sequence=1`); err != nil {
		t.Fatal(err)
	}
	if n, err := (&Store{db: db}).ExpireUpgrades(ctx); err != nil || n != 1 {
		t.Fatal("expiry worker", n, err)
	}
	before = auditCount(t, ctx, db)
	if _, err := db.ExecContext(ctx, `UPDATE node_upgrade_outcomes SET voided_at=clock_timestamp(),void_reason='placement' WHERE sequence=2`); err != nil {
		t.Fatal(err)
	}
	check(upgradeRestoreCounts{Unreported: 1, UnreportedVoided: 1, UnreportedExpired: 1, ConsumedUnreported: 1})
	if _, err := db.ExecContext(ctx, `UPDATE node_upgrade_outcomes SET reported_at=clock_timestamp(),receipt='receipt', report_sha256=sha256('receipt'),authorization_state='voided' WHERE sequence=2`); err != nil {
		t.Fatal(err)
	}
	want := upgradeRestoreCounts{Unreported: 1, UnreportedExpired: 1, Reported: 1}
	check(want)
	refuse(pin, upgradeRestoreJournal{node, pin.InstallSHA256, pin.InstallSHA256, true, []upgradeRestoreAttempt{}})
	j.HeadSHA256 = upgradeHistoryHash([]byte("different receipt"))
	j.Attempts[0].ReceiptSHA256 = j.HeadSHA256
	refuse(pin, j)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if got, err := reconcileUpgradeRestore(cancelled, db, node, pin, j); err == nil || got != (upgradeRestoreCounts{}) {
		t.Fatal("cancelled review", got, err)
	}
	unchanged(t, ctx, db, before, "read-only reconciliation")
}
