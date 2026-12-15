//go:build integration

package machines

import (
	"database/sql"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestTeardownAssignmentTables(t *testing.T) {
	f, _, reader := assignmentReaderFixture(t)
	ctx := t.Context()
	opts := &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	tx, err := reader.BeginTx(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := pinTeardownAssignmentTables(ctx, tx, f.Schema); err != nil {
		t.Fatal("column grants", err)
	}
	// Probe from a separate session without depending on timing or a
	// concurrent DDL transaction. NOWAIT must fail only while the pin lives.
	probe := func(table string, held bool) {
		t.Helper()
		other, err := f.Owner.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Rollback()
		_, err = other.ExecContext(ctx, "LOCK TABLE "+table+" IN ACCESS EXCLUSIVE MODE NOWAIT")
		var pg *pgconn.PgError
		if held {
			if !errors.As(err, &pg) || pg.Code != "55P03" {
				t.Fatalf("missing reader lock on %s: %v", table, err)
			}
		} else if err != nil {
			t.Fatalf("reader retained lock on %s: %v", table, err)
		}
	}
	tables := []string{"auth_users", "node_capacities", "outbox_events", "machine_deletions"}
	for _, table := range tables {
		probe(table, true)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, table := range tables {
		probe(table, false)
	}

	// Exercise the post-lock identity check independently of the caller's
	// search_path setup. All four permanent names still exist in the catalog.
	conn, err := f.Owner.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err = conn.ExecContext(ctx, "CREATE TEMP TABLE outbox_events (operation_id text)"); err != nil {
		t.Fatal(err)
	}
	shadow, err := conn.BeginTx(ctx, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer shadow.Rollback()
	if err := pinTeardownAssignmentTables(ctx, shadow, f.Schema); !errors.Is(err, ErrConflict) {
		t.Fatal("temporary relation accepted", err)
	}
}
