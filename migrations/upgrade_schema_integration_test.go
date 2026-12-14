//go:build integration

package migrations

import (
	"database/sql"
	"errors"
	"testing"
)

func TestUpgradeSchemaLock(t *testing.T) {
	db, ctx := testDatabase(t)
	if err := Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	begin := func(level sql.IsolationLevel) *sql.Tx {
		t.Helper()
		tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: level})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tx.Rollback() })
		return tx
	}
	stale := begin(sql.LevelRepeatableRead)
	if err := LockUpgradeSchema(ctx, stale); err == nil {
		t.Fatal("stale snapshot isolation accepted")
	}
	stale.Rollback()
	reader := begin(sql.LevelReadCommitted)
	if err := LockUpgradeSchema(ctx, reader); err != nil {
		t.Fatal(err)
	}
	peer := begin(sql.LevelReadCommitted)
	if err := LockUpgradeSchema(ctx, peer); err != nil {
		t.Fatal(err)
	}
	if err := peer.Commit(); err != nil {
		t.Fatal(err)
	}
	probe := func(want bool) {
		t.Helper()
		var ok bool
		if err := db.QueryRowContext(ctx, "SELECT pg_try_advisory_xact_lock($1)", advisoryKey).Scan(&ok); err != nil || ok != want {
			t.Fatal("exclusive migration lock", ok, err)
		}
	}
	probe(false)
	if err := reader.Rollback(); err != nil {
		t.Fatal(err)
	}
	probe(true)
	if _, err := db.ExecContext(ctx, "UPDATE schema_migrations SET sha256=repeat('0',64) WHERE version=1"); err != nil {
		t.Fatal(err)
	}
	if err := LockUpgradeSchema(ctx, begin(sql.LevelReadCommitted)); !errors.Is(err, ErrDrift) {
		t.Fatal("drift", err)
	}
}
