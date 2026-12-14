//go:build integration

package machines

import (
	"errors"
	"testing"
	"time"
)

func TestUpgradeAppendExpiresDuringAuditWait(t *testing.T) {
	for _, bound := range []string{"grant", "observation", "certificate"} {
		t.Run(bound, func(t *testing.T) { checkUpgradeAuditWindow(t, bound) })
	}
}

func checkUpgradeAuditWindow(t *testing.T, bound string) {
	db, ctx, actor, prior, signer, p := upgradeAppendFixture(t)
	before := auditCount(t, ctx, db)
	holder := upgradeMaintenanceTx(t, db, ctx)
	defer holder.Rollback()
	var blocker, waiter int
	if err := holder.QueryRowContext(ctx, "SELECT pg_backend_pid() FROM audit_chain_head FOR UPDATE").Scan(&blocker); err != nil {
		t.Fatal(err)
	}
	tx := upgradeMaintenanceTx(t, db, ctx)
	lock, err := lockUpgradeMaintenance(ctx, tx, actor, p.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRowContext(ctx, "SELECT pg_backend_pid(),clock_timestamp()").Scan(&waiter, &p.IssuedAt); err != nil {
		t.Fatal(err)
	}
	p.IssuedAt = p.IssuedAt.UTC()
	deadline := p.IssuedAt.Add(time.Second)
	p.ExpiresAt = deadline
	until := p.IssuedAt.Add(time.Minute)
	if bound != "grant" {
		p.ExpiresAt = until
		var genesis upgradeGenesis
		genesis.proof.ObservedAt = p.IssuedAt
		genesis.proof.CertificateExpires = p.IssuedAt.Add(time.Hour)
		if bound == "observation" {
			genesis.proof.ObservedAt = deadline.Add(-30 * time.Second)
		} else {
			genesis.proof.CertificateExpires = deadline.Add(30 * time.Minute)
		}
		until = genesis.reviewUntil()
	}
	signed, err := signer.SignUpgrade(p)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := upgradeEnvelopeRequestDigest(p, prior.InstallSHA256)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		got, err := lock.appendUpgrade(ctx, prior, "expire waiting for audit", digest, signed, until)
		if got != nil {
			err = errors.New("expired candidate disclosed")
		}
		done <- err
	}()
	// Establish that the issuer has passed its first expiry check and
	// reached the head lock. Release only after the database deadline.
	waitForUpgradeBlock(t, db, ctx, blocker, waiter, done)
	if _, err := holder.ExecContext(ctx, "SELECT pg_sleep(GREATEST(0,extract(epoch FROM $1::timestamptz-clock_timestamp())))", deadline); err != nil {
		t.Fatal(err)
	}
	if err := holder.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, ErrConflict) {
		t.Fatal("wanted rollback after delayed audit lock", err)
	}
	unchanged(t, ctx, db, before, "expired candidate")
	var clean bool
	if err := db.QueryRowContext(ctx, `SELECT sequence=0 AND canonical_bytes=0 AND last_issued_at IS NULL
 AND encode(head_sha256,'hex')=$1 AND NOT EXISTS (SELECT FROM node_service_upgrades)
 AND NOT EXISTS (SELECT FROM node_upgrade_outcomes) FROM node_upgrade_heads`, prior.HeadSHA256).Scan(&clean); err != nil || !clean {
		t.Fatal("expired issuance changed retained history", err)
	}
}
