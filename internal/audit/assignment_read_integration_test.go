//go:build integration

package audit

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

type expiredAssignmentRead struct{ context.Context }

func (expiredAssignmentRead) Deadline() (time.Time, bool) { return time.Unix(1, 0), true }

func TestAssignmentReadSnapshot(t *testing.T) {
	f := rolesplittest.New(t)
	ctx := t.Context()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	appendEvent := func(i int) {
		tx, err := f.Owner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := RecordAndCommit(ctx, tx, revokeEvent(i)); err != nil {
			t.Fatal(err)
		}
	}
	appendEvent(1)
	_, digest := head(t, ctx, f.Owner)
	pin := [32]byte(digest)
	begin := func(options sql.TxOptions) *sql.Tx {
		tx, err := f.Runtime.BeginTx(ctx, &options)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tx.Rollback() })
		return tx
	}
	safe := sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead}
	tx := begin(safe)
	if rows, err := ReadAssignmentRows(ctx, tx, f.Schema, 1, pin); !errors.Is(err, ErrWriterRole) || rows != nil {
		t.Fatal("writer accepted", err)
	}
	tx.Rollback()
	for _, q := range []string{"REVOKE INSERT ON audit_events FROM ", "REVOKE UPDATE ON audit_chain_head FROM "} {
		if _, err := f.Owner.ExecContext(ctx, q+f.RuntimeRole); err != nil {
			t.Fatal(err)
		}
	}
	for _, opts := range []sql.TxOptions{{ReadOnly: true}, {Isolation: sql.LevelRepeatableRead}} {
		tx := begin(opts)
		if rows, err := ReadAssignmentRows(ctx, tx, f.Schema, 1, pin); err == nil || rows != nil {
			t.Fatal("unsafe transaction")
		}
		tx.Rollback()
	}
	tx = begin(safe)
	check := func(tx *sql.Tx, n int) {
		got, err := ReadAssignmentRows(ctx, tx, f.Schema, 1, pin)
		if err != nil || len(got) != n {
			t.Fatalf("got %d rows, want %d, err %v", len(got), n, err)
		}
	}
	check(tx, 1)
	appendEvent(2)
	check(tx, 1)
	fresh := begin(safe)
	check(fresh, 2)
	fresh.Rollback()
	if rows, err := ReadAssignmentRows(expiredAssignmentRead{ctx}, tx, f.Schema, 1, pin); err == nil || rows != nil {
		t.Fatal("elapsed deadline without timer delivery accepted")
	}
	if rows, err := ReadAssignmentRows(ctx, tx, "public", 1, pin); err == nil || rows != nil {
		t.Fatal("unexpected schema accepted")
	}
	for _, seq := range []int64{0, 2, MaxAssignmentRows + 1} {
		if got, err := ReadAssignmentRows(ctx, tx, f.Schema, seq, pin); err == nil || got != nil {
			t.Fatal("invalid retained point", seq)
		}
	}

	tx.Rollback()
	// Even a policy which happens to admit every current event can conceal
	// future rows. The reader must reject it.
	for _, q := range []string{"ALTER TABLE audit_events ENABLE ROW LEVEL SECURITY", "CREATE POLICY visible ON audit_events FOR SELECT USING (true)"} {
		if _, err := f.Owner.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	tx = begin(safe)
	if rows, err := ReadAssignmentRows(ctx, tx, f.Schema, 1, pin); err == nil || rows != nil {
		t.Fatal("policy-controlled history accepted")
	}
}
