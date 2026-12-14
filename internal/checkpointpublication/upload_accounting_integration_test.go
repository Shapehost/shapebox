//go:build integration

package checkpointpublication

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/rolesplittest"
)

// A synthetic project can afford one more 129 MiB upload after its existing
// 11 MiB snapshot. Each node has a single free staging slot. No migrations.
type uploadCandidate struct {
	e  Evidence
	op string
}

func (c uploadCandidate) reserve(ctx context.Context, tx *sql.Tx, omitProjectLock bool) error {
	s := c.e.Local.Source
	b := UploadBudget{ProjectID: s.ProjectID, NodeID: s.NodeID}
	q := "SELECT remote_mib,pending_limit,disk_mib FROM projects WHERE id=$1"
	if !omitProjectLock {
		q += " FOR UPDATE"
	}
	if err := tx.QueryRowContext(ctx, q, b.ProjectID).Scan(&b.RemoteMiB, &b.PendingLimit, &b.ProjectDiskMiB); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, "SELECT disk_mib FROM nodes WHERE id=$1 FOR UPDATE", b.NodeID).Scan(&b.NodeDiskMiB); err != nil {
		return err
	}

	// Take a fresh READ COMMITTED snapshot after acquiring both locks.
	var u UploadUsage
	err := tx.QueryRowContext(ctx, `
 SELECT COALESCE(sum(remote_mib) FILTER (WHERE project=$1),0),
 count(*) FILTER (WHERE project=$1 AND staging_mib>0),
 count(*) FILTER (WHERE node=$2 AND staging_mib>0),
 COALESCE(sum(staging_mib) FILTER (WHERE project=$1),0),
 COALESCE(sum(staging_mib) FILTER (WHERE node=$2),0)
 FROM charges`, b.ProjectID, b.NodeID).Scan(&u.RemoteMiB, &u.ProjectPending, &u.NodePending, &u.ProjectDiskMiB, &u.NodeDiskMiB)
	if err != nil {
		return err
	}

	var a UploadAccount
	err = tx.QueryRowContext(ctx, `SELECT operation,checkpoint,manifest,command,remote_mib FROM charges WHERE operation=$1`, c.op).
		Scan(&a.hold.OperationID, &a.hold.CheckpointID, &a.hold.ManifestSHA256, &a.hold.CommandSHA256, &a.remoteMiB)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	a.usage = u
	next, err := a.Reserve(b, u, c.e, c.op)
	if err != nil || next == a {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO charges VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		c.op, b.ProjectID, b.NodeID, next.hold.CheckpointID, next.hold.ManifestSHA256, next.hold.CommandSHA256,
		next.Usage().RemoteMiB-u.RemoteMiB, next.Usage().NodeDiskMiB-u.NodeDiskMiB)
	return err
}

func TestUploadAccountingPostgres(t *testing.T) {
	for _, tc := range []struct {
		name                                                                    string
		sharedNode, separateProject, replay, changed, rollback, omitProjectLock bool
		want                                                                    error
	}{
		{name: "last_project_quota", want: ErrUploadCapacity},
		{name: "last_node_slot", sharedNode: true, separateProject: true, want: ErrUploadCapacity},
		{name: "rollback", rollback: true},
		{name: "lost_ack", sharedNode: true, replay: true},
		{name: "changed_replay", sharedNode: true, replay: true, changed: true, want: ErrInvalid},
		{name: "unlocked_double_spend_control", omitProjectLock: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db := rolesplittest.New(t).Owner
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			_, _, e, op := uploadFixture()
			first := uploadCandidate{e, op}
			second := first
			if !tc.replay {
				second.op = strings.Repeat("d", 32)
				second.e.Local.CheckpointID = strings.Repeat("e", 32)
			}
			if tc.separateProject {
				second.e.Local.Source.ProjectID = strings.Repeat("f", 32)
			}
			if !tc.sharedNode {
				second.e.Local.Source.NodeID = "node-2"
			}
			if tc.changed {
				second.e.SuspendResultSHA256 = classFixtureHash("changed")
			}
			second.e.LocalManifestSHA256 = second.e.Local.SHA256()

			_, err := db.ExecContext(ctx, `
 CREATE TABLE projects (id text PRIMARY KEY,remote_mib bigint,pending_limit bigint,disk_mib bigint);
 CREATE TABLE nodes (id text PRIMARY KEY,disk_mib bigint);
 CREATE TABLE charges (operation text PRIMARY KEY,project text REFERENCES projects,node text REFERENCES nodes,
 checkpoint text,manifest text,command text,remote_mib bigint,staging_mib bigint);`)
			must(err)
			for _, c := range []uploadCandidate{first, second} {
				s := c.e.Local.Source
				_, err = db.ExecContext(ctx, `INSERT INTO projects VALUES ($1,140,4,500) ON CONFLICT DO NOTHING`, s.ProjectID)
				must(err)
				_, err = db.ExecContext(ctx, `INSERT INTO nodes VALUES ($1,500) ON CONFLICT DO NOTHING`, s.NodeID)
				must(err)
				_, err = db.ExecContext(ctx, `INSERT INTO charges (operation,project,remote_mib,staging_mib) VALUES ('snapshot-'||$1,$1,11,0) ON CONFLICT DO NOTHING`, s.ProjectID)
				must(err)
			}
			begin := func() (*sql.Tx, int) {
				t.Helper()
				tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
				must(err)
				var pid int
				must(tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid))
				return tx, pid
			}
			a, pidA := begin()
			b, pidB := begin()
			defer b.Rollback()
			defer a.Rollback()
			must(first.reserve(ctx, a, tc.omitProjectLock))
			done := make(chan error, 1)
			go func() { done <- second.reserve(ctx, b, tc.omitProjectLock) }()
			if tc.omitProjectLock {
				// Different node locks do not protect the shared quota. Force both
				// reads and inserts before either commit to reproduce oversubscription.
				must(<-done)
				must(a.Commit())
				must(b.Commit())
			} else {
				for {
					var blocked bool
					must(db.QueryRowContext(ctx, `SELECT $1::int=ANY(pg_blocking_pids($2))`, pidA, pidB).Scan(&blocked))
					if blocked {
						break
					}
					select {
					case err := <-done:
						t.Fatalf("second admission did not wait: %v", err)
					case <-time.After(5 * time.Millisecond):
					}
				}
				if tc.rollback {
					must(a.Rollback())
				} else {
					must(a.Commit())
				}
				if err := <-done; !errors.Is(err, tc.want) {
					t.Fatalf("second admission got %v, want %v", err, tc.want)
				}
				if tc.want != nil {
					must(b.Rollback())
				} else {
					must(b.Commit())
				}
			}

			winner := first
			if tc.rollback {
				winner = second
			}
			// Discard the original response and retry in a fresh transaction.
			retry, _ := begin()
			defer retry.Rollback()
			must(winner.reserve(ctx, retry, false))
			must(retry.Commit())

			var uploads, remote, staging, winningRows, overspent int
			must(db.QueryRowContext(ctx, `
 SELECT count(*),sum(remote_mib),sum(staging_mib),
 count(*) FILTER (WHERE operation=$1 AND checkpoint=$2 AND manifest=$3),
 (SELECT count(*) FROM projects p WHERE (SELECT sum(remote_mib) FROM charges WHERE project=p.id)>p.remote_mib)
 FROM charges WHERE checkpoint IS NOT NULL`, winner.op, winner.e.Local.CheckpointID, winner.e.LocalManifestSHA256).
				Scan(&uploads, &remote, &staging, &winningRows, &overspent))
			wantRows, wantOver := 1, 0
			if tc.omitProjectLock {
				wantRows, wantOver = 2, 1
			}
			if uploads != wantRows || remote != 129*wantRows || staging != 40*wantRows || winningRows != 1 || overspent != wantOver {
				t.Fatalf("rows=%d remote=%d staging=%d winner=%d over-budget projects=%d", uploads, remote, staging, winningRows, overspent)
			}
		})
	}
}
