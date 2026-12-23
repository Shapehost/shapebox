//go:build integration

package machines

import (
	"context"
	"testing"
	"time"
)

func TestPublicationCollectionRechecksDuePick(t *testing.T) {
	for _, scenario := range []string{"deferred", "grace", "replaced", "revoked"} {
		t.Run(scenario, func(t *testing.T) {
			s, db, ctx, cert, _, pub, backend := publicationRestoreFixture(t)
			tomb, _, err := s.TombstonePublication(ctx, "operator", "project", pub.ID, "delete", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			expireGrace(t, db, ctx, pub.ID)
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			gate, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Rollback()
			var pid int
			if err := gate.QueryRowContext(ctx, `SELECT pg_backend_pid() FROM project_quotas WHERE project_id='project' FOR UPDATE`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			// The collector has selected a due publication but cannot yet
			// lock its project. Change the eligibility before it proceeds.
			type result struct {
				work *PublicationCollection
				err  error
			}
			done := make(chan result, 1)
			go func() {
				work, err := s.NextPublicationCollection(ctx, cert, backend)
				done <- result{work, err}
			}()
			for {
				var waiting bool
				if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				select {
				case got := <-done:
					t.Fatal("collector did not wait for quota lock", got.err)
				case <-time.After(5 * time.Millisecond):
				}
			}
			exec := func(q string, args ...any) {
				t.Helper()
				if _, err := gate.ExecContext(ctx, q, args...); err != nil {
					t.Fatal(err)
				}
			}
			want := tomb.OperationID
			switch scenario {
			case "deferred":
				exec(`UPDATE snapshot_publication_tombstones SET deferred_reason='backend_unavailable',
					next_check_at=clock_timestamp()+interval '1 minute' WHERE operation_id=$1`, want)
			case "grace":
				// Simulate the database clock moving back across the grace
				// boundary, while next_check_at alone still permits a poll.
				exec(`UPDATE snapshot_publication_tombstones SET grace_until=clock_timestamp()+interval '1 hour' WHERE operation_id=$1`, want)
			case "replaced", "revoked":
				// Seed an undo and, optionally, another already-due deletion
				// on the same publication and collector while holding the lock.
				operation := func(action string) string {
					key, err := id()
					if err != nil {
						t.Fatal(err)
					}
					exec(`INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state)
						VALUES($1,'project',$2,$1,decode(repeat('a',64),'hex'),'{}')`, key, action)
					return key
				}
				exec(`UPDATE snapshot_publication_tombstones SET revoked_at=clock_timestamp(),revoke_operation_id=$2 WHERE operation_id=$1`, want, operation("snapshot.publication.delete.revoke"))
				if scenario == "replaced" {
					want = operation("snapshot.publication.delete")
					exec(`INSERT INTO snapshot_publication_tombstones(operation_id,publication_id,project_id,node_id,collector_node_id,requested_by,tombstoned_at,grace_until,next_check_at)
						SELECT $2,publication_id,project_id,node_id,collector_node_id,requested_by,revoked_at,revoked_at,revoked_at
						FROM snapshot_publication_tombstones WHERE operation_id=$1`, tomb.OperationID, want)
				}
			}
			if err := gate.Commit(); err != nil {
				t.Fatal(err)
			}
			if got := <-done; got.err != nil || got.work != nil {
				t.Fatal("stale collector pick", got.work != nil, got.err)
			}
			var intact bool
			if err := db.QueryRowContext(ctx, `SELECT collection_started_at IS NULL AND collection_attempts=0 AND collection_lease_until IS NULL
				AND COALESCE(deferred_reason,'')=CASE WHEN $2='deferred' THEN 'backend_unavailable' ELSE '' END
				FROM snapshot_publication_tombstones WHERE operation_id=$1`, want, scenario).Scan(&intact); err != nil || !intact || !remoteHeld(t, db, ctx, pub.ID) {
				t.Fatal("stale pick changed the tombstone or charge", err)
			}
			if scenario == "revoked" {
				return
			}
			expireGrace(t, db, ctx, pub.ID)
			work, err := s.NextPublicationCollection(ctx, cert, backend)
			if err != nil || work == nil || work.TombstoneOperationID != want {
				t.Fatal("fresh poll did not select the current deletion", err)
			}
		})
	}
}
