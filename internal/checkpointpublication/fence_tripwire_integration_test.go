//go:build integration

package checkpointpublication

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/rolesplittest"
)

// TestFenceTripwire models one intent and one checkpoint in an empty disposable
// database. Only the admission predicate is shared with the offline checker.
// Neither operation is a production writer or a grant of restore authority.
func TestFenceTripwire(t *testing.T) {
	for _, tc := range []struct {
		name                                string
		admitFirst, rollbackFirst, accepted bool
	}{
		{"refused_before_admission", false, false, false},
		{"accepted_before_revocation", false, false, true},
		{"refused_after_admission", true, false, false},
		{"attempt_rolled_back", true, true, false},
		{"observation_rolled_back", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := rolesplittest.New(t).Owner
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			f := plannedFence(t)
			f.h.Reachable = false
			f.i.RelinquishOperationID = ""
			f.i.RevokedAt = f.i.IntentAt.Add(30 * time.Second)
			boot := validBootEvidence(f.i)
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			_, err := db.ExecContext(ctx, `
				CREATE TABLE source (node text PRIMARY KEY, assigned text NOT NULL);
				CREATE TABLE observations (boot text NOT NULL, seen timestamptz NOT NULL, accepted boolean NOT NULL);
				CREATE TABLE attempt (checkpoint text PRIMARY KEY, target text NOT NULL, successor text NOT NULL,
				 contradicted_after_admission boolean NOT NULL DEFAULT false);
				CREATE TABLE incident (checkpoint text PRIMARY KEY REFERENCES attempt);`)
			must(err)
			_, err = db.ExecContext(ctx, `INSERT INTO source VALUES ($1,$1)`, f.i.Source.NodeID)
			must(err)
			// Both controls must be harmless even when accepted.
			_, err = db.ExecContext(ctx, `INSERT INTO observations VALUES ($1,$2,true),($3,$4,true)`,
				f.i.BootID, f.i.IntentAt.Add(-time.Second), boot.Report.Generation.BootID, boot.AcceptedAt)
			must(err)
			begin := func() (*sql.Tx, int) {
				t.Helper()
				tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
				must(err)
				var pid int
				must(tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid))
				return tx, pid
			}
			lock := func(tx *sql.Tx) error {
				var node string
				return tx.QueryRowContext(ctx, `SELECT node FROM source WHERE node=$1 FOR UPDATE`, f.i.Source.NodeID).Scan(&node)
			}
			admit := func(tx *sql.Tx) error {
				if err := lock(tx); err != nil {
					return err
				}
				// Take a fresh statement snapshot after the wait. Refusal never hides
				// evidence and a later new-boot report cannot clear the old observation.
				h := f.h
				if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM observations WHERE boot=$1 AND seen>$2)`,
					f.i.BootID, f.i.IntentAt).Scan(&h.OldBootAfterIntent); err != nil {
					return err
				}
				if err := CheckSourceFence(f.m, f.pin, f.i, h, boot); err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `INSERT INTO attempt VALUES ($1,'target','successor')`, f.i.CheckpointID); err != nil {
					return err
				}
				_, err := tx.ExecContext(ctx, `UPDATE source SET assigned='target'`)
				return err
			}
			seen := f.i.RevokedAt.Add(time.Second)
			if tc.accepted {
				seen = f.i.RevokedAt.Add(-time.Second)
			}
			if tc.admitFirst {
				seen = f.i.CheckedAt.Add(time.Second)
			}
			observe := func(tx *sql.Tx) error {
				if err := lock(tx); err != nil {
					return err
				}
				_, err := tx.ExecContext(ctx, `
				 WITH report AS (INSERT INTO observations VALUES ($1,$2,$3) RETURNING boot,seen),
				 flagged AS (UPDATE attempt SET contradicted_after_admission=true
				  WHERE checkpoint=$4 AND EXISTS(SELECT FROM report WHERE boot=$1 AND seen>$5)
				  RETURNING checkpoint)
				 INSERT INTO incident SELECT checkpoint FROM flagged ON CONFLICT DO NOTHING`,
					f.i.BootID, seen, tc.accepted, f.i.CheckpointID, f.i.IntentAt)
				return err
			}
			first, second := observe, admit
			if tc.admitFirst {
				first, second = admit, observe
			}
			a, pidA := begin()
			b, pidB := begin()
			defer b.Rollback()
			defer a.Rollback()
			must(first(a))
			done := make(chan error, 1)
			go func() { done <- second(b) }()
			for {
				var waiting bool
				must(db.QueryRowContext(ctx, `SELECT $1::int=ANY(pg_blocking_pids($2))`, pidA, pidB).Scan(&waiting))
				if waiting {
					break
				}
				select {
				case err := <-done:
					t.Fatalf("second writer escaped lock: %v", err)
				case <-time.After(5 * time.Millisecond):
				}
			}
			if tc.rollbackFirst {
				must(a.Rollback())
			} else {
				must(a.Commit())
			}
			admitted := tc.admitFirst != tc.rollbackFirst
			observed := tc.admitFirst || !tc.rollbackFirst
			if !tc.admitFirst && observed {
				if err := <-done; !errors.Is(err, ErrFenceContradicted) {
					t.Fatalf("admission: %v", err)
				}
				must(b.Rollback())
			} else {
				must(<-done)
				must(b.Commit())
			}
			checkState := func(wantReports int) {
				t.Helper()
				var assigned string
				var reports, attempts, flagged, incidents int
				must(db.QueryRowContext(ctx, `SELECT assigned,
				(SELECT count(*) FROM observations WHERE boot=$1 AND seen=$2 AND accepted=$3),
				(SELECT count(*) FROM attempt WHERE checkpoint=$4 AND target='target' AND successor='successor'),
				(SELECT count(*) FROM attempt WHERE contradicted_after_admission),
				(SELECT count(*) FROM incident) FROM source`, f.i.BootID, seen, tc.accepted, f.i.CheckpointID).
					Scan(&assigned, &reports, &attempts, &flagged, &incidents))
				wantAssigned := f.i.Source.NodeID
				wantAttempts, wantIncidents := 0, 0
				if admitted {
					wantAssigned = "target"
					wantAttempts = 1
				}

				if admitted && observed {
					wantIncidents = 1
				}
				if assigned != wantAssigned || reports != wantReports || attempts != wantAttempts || flagged != wantIncidents || incidents != wantIncidents {
					t.Fatalf("assigned=%q reports=%d attempts=%d flagged=%d incidents=%d", assigned, reports, attempts, flagged, incidents)
				}
			}
			if !observed {
				checkState(0)
				return
			}
			checkState(1)
			// A repeat keeps both reports, but raises at most one incident.
			repeat, _ := begin()
			defer repeat.Rollback()
			must(observe(repeat))
			must(repeat.Commit())
			_, err = db.ExecContext(ctx, `INSERT INTO observations VALUES ($1,$2,false)`, boot.Report.Generation.BootID, seen.Add(time.Second))
			must(err)
			f.i.CheckedAt = f.i.CheckedAt.Add(time.Minute)
			f.h.ObservedAt = f.i.CheckedAt
			retry, _ := begin()
			defer retry.Rollback()
			if err := admit(retry); !errors.Is(err, ErrFenceContradicted) {
				t.Fatalf("retry: %v", err)
			}
			must(retry.Rollback())
			checkState(2)
		})
	}
}
