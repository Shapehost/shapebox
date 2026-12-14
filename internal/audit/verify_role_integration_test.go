//go:build integration

package audit

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/rolesplittest"
	"github.com/shapehost/shapebox/migrations"
)

func TestVerifierTracksIndirectWritePrivileges(t *testing.T) {
	f := rolesplittest.New(t)
	ctx := context.Background()
	if _, err := migrations.ApplyForRuntime(ctx, f.Owner, f.RuntimeRole, 0); err != nil {
		t.Fatal(err)
	}
	exec := func(db *sql.DB, stmt string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			t.Fatal(stmt, err)
		}
	}
	check := func(db *sql.DB, writer bool) {
		t.Helper()
		r, err := VerifyDatabase(ctx, db, 1, false)
		if writer {
			if !errors.Is(err, ErrWriterRole) {
				t.Errorf("write-capable verifier was not refused: %v", err)
			}
			r, err = VerifyDatabase(ctx, db, 1, true)
		}
		if err != nil || r.WriterRole != writer || r.Result != ResultPassUnanchoredTail {
			t.Errorf("want writer=%v, got %+v, %v", writer, r, err)
		}
	}
	// Keep the same reviewer connection throughout the grant/revoke cycle.
	f.Runtime.SetMaxOpenConns(1)
	exec(f.Owner, "REVOKE INSERT ON audit_events FROM "+f.RuntimeRole)
	exec(f.Owner, "REVOKE UPDATE ON audit_chain_head FROM "+f.RuntimeRole)
	check(f.Runtime, false)
	for _, grant := range []string{"INSERT (seq) ON audit_events", "UPDATE (row_hash) ON audit_chain_head", "TRIGGER ON audit_events"} {
		t.Log(grant)
		exec(f.Owner, "GRANT "+grant+" TO "+f.RuntimeRole)
		check(f.Runtime, true)
		exec(f.Owner, "REVOKE "+grant+" FROM "+f.RuntimeRole)
		check(f.Runtime, false)
	}
	// A login can SET ROLE to a writer even when it inherits no grants.
	writer := f.RuntimeRole + "_writer"
	exec(f.Admin, "CREATE ROLE "+writer+" NOLOGIN")
	t.Cleanup(func() { exec(f.Admin, "DROP OWNED BY "+writer); exec(f.Admin, "DROP ROLE "+writer) })
	exec(f.Owner, "GRANT USAGE ON SCHEMA "+f.Schema+" TO "+writer)
	exec(f.Owner, "GRANT INSERT ON audit_events TO "+writer)
	exec(f.Admin, "GRANT "+writer+" TO "+f.RuntimeRole+" WITH INHERIT FALSE, SET TRUE")
	check(f.Runtime, true)
	exec(f.Admin, "REVOKE "+writer+" FROM "+f.RuntimeRole)
	check(f.Runtime, false)
	// A writer operating as a reader may still RESET ROLE.
	exec(f.Admin, "GRANT "+f.RuntimeRole+" TO "+f.OwnerRole+" WITH INHERIT FALSE, SET TRUE")
	f.Owner.SetMaxOpenConns(1)
	exec(f.Owner, "SET ROLE "+f.RuntimeRole)
	check(f.Owner, true)
}
