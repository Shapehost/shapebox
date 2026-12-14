//go:build integration

package migrations

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/operations"
)

// A concurrent build is visible but invalid while waiting for old writers.
// Preflight must distinguish this from a failed build before suggesting DROP.
func TestUpgradeCheckDuringActivePrebuild(t *testing.T) {
	for _, slow := range SlowMigrations() {
		for _, ix := range slow.Indexes {
			t.Run(ix.Name, func(t *testing.T) {
				db, ctx := testDatabase(t)
				plan := migrationPlan()[:slow.Version]
				if err := apply(ctx, db, plan[:len(plan)-1]); err != nil {
					t.Fatal(err)
				}
				fillOperations(t, ctx, db, 4096)
				for _, other := range slow.Indexes {
					if other.Name != ix.Name {
						if _, err := db.ExecContext(ctx, other.Statement); err != nil {
							t.Fatal(err)
						}
					}
				}
				builder, err := db.Conn(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer builder.Close()
				var buildPID, writerPID int
				if err := builder.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&buildPID); err != nil {
					t.Fatal(err)
				}
				writer, err := db.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer writer.Rollback()
				if _, err := writer.ExecContext(ctx, "LOCK TABLE "+ix.Table+" IN ROW EXCLUSIVE MODE"); err != nil {
					t.Fatal(err)
				}
				if err := writer.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&writerPID); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() {
					_, err := builder.ExecContext(ctx, ix.Statement)
					done <- err
				}()
				for {
					var waiting bool
					if err := db.QueryRowContext(ctx, "SELECT $1::int = ANY(pg_blocking_pids($2))", writerPID, buildPID).Scan(&waiting); err != nil {
						t.Fatal(err)
					}
					if waiting {
						break
					}
					select {
					case err := <-done:
						t.Fatal("builder did not wait for writer", err)
					case <-time.After(5 * time.Millisecond):
					}
				}
				report := func() SlowMigrationReport {
					t.Helper()
					r, err := upgradeCheck(ctx, db, plan, []SlowMigration{slow})
					if err != nil || len(r.SlowMigrations) != 1 || r.AppliedVersion != slow.Version-1 {
						t.Fatal("preflight", err, r.AppliedVersion)
					}
					return r.SlowMigrations[0]
				}
				active := report()
				if !active.PrebuildRecommended || len(active.Statements) != 0 || !strings.Contains(active.Advice, "in progress") {
					t.Fatalf("unsafe advice during index build: %s %v", active.Advice, active.Statements)
				}

				// Admit and transition while CREATE INDEX CONCURRENTLY waits, then
				// replay across cancellation, repair and migration.
				store := operations.Store{DB: db}
				request := operations.Request{ProjectID: "project", Action: "machine.create", IdempotencyKey: "active", DesiredState: []byte("{}")}
				var id string
				history := func(replay bool) {
					t.Helper()
					op, fresh, err := store.Admit(ctx, request)
					if err != nil || fresh == replay || replay && (op.ID != id || op.Revision != 2) {
						t.Fatal("admission", fresh, err)
					}
					id = op.ID
					for i, status := range []string{"running", "succeeded"} {
						r, fresh, err := store.Transition(ctx, operations.TransitionRequest{ProjectID: op.ProjectID, OperationID: op.ID, Key: status, ExpectedRevision: int64(i), Status: status})
						if err != nil || fresh == replay || r.Revision != int64(i+1) || r.Status != status {
							t.Fatal("transition", status, fresh, err)
						}
					}
				}
				history(false)
				var canceled bool
				if err := db.QueryRowContext(ctx, "SELECT pg_cancel_backend($1)", buildPID).Scan(&canceled); err != nil || !canceled {
					t.Fatal("cancel own fixture build", err)
				}
				if err := <-done; sqlState(err) != "57014" {
					t.Fatal("expected cancelled build", err)
				}
				if err := writer.Rollback(); err != nil {
					t.Fatal(err)
				}
				failed := report()
				if !slices.Equal(failed.Statements, []string{"DROP INDEX CONCURRENTLY " + ix.Name + ";", ix.Statement}) {
					t.Fatal("unexpected repair", failed)
				}
				if err := apply(ctx, db, plan); sqlState(err) != "42P07" || ledgerCount(t, ctx, db) != len(plan)-1 {
					t.Fatal("invalid index did not block upgrade", err)
				}
				history(true)
				for _, statement := range failed.Statements {
					if _, err := db.ExecContext(ctx, statement); err != nil {
						t.Fatal(err)
					}
				}
				if ready := report(); ready.PrebuildRecommended || len(ready.Statements) != 0 {
					t.Fatal("unexpected advice after rebuild", ready)
				}
				for range 2 {
					if err := apply(ctx, db, plan); err != nil || ledgerCount(t, ctx, db) != len(plan) {
						t.Fatal("apply", err)
					}
					history(true)
				}
			})
		}
	}
}
