//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"
	"time"
)

// A quota reduction and a replacement publication compete for the last
// remote reservation. Both must see the outcome of the collector's transaction
// even when its caller never receives a commit acknowledgement.
func TestPublicationCollectionQueuedQuotaChanges(t *testing.T) {
	for _, scenario := range []string{"rollback", "shrink-first", "publish-first"} {
		t.Run(scenario, func(t *testing.T) {
			s, db, ctx, cert, snap, p, backend := publicationRestoreFixture(t)
			quota := PublicationQuota{RemoteMiB: p.RemoteMiB, PendingLimit: 8}
			if err := s.ConfigurePublicationQuota(ctx, "admin", "project", quota); err != nil {
				t.Fatal(err)
			}
			tomb, _, err := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete", time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			expireGrace(t, db, ctx, p.ID)
			claim, err := s.NextPublicationCollection(ctx, cert, backend)
			if err != nil || claim == nil || claim.PublicationID != p.ID {
				t.Fatal("collection", err)
			}
			report := completedReport(*claim)

			// Hold the final reservation update, then observe each lock dependency
			// in PostgreSQL before letting the collector finish.
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			gate := holdRow(t, db, ctx, `SELECT publication_id FROM snapshot_publication_reservations WHERE publication_id=$1 FOR UPDATE`, p.ID)
			var pid int
			if err := gate.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
				t.Fatal(err)
			}
			waitBehind := func(blocker int, done <-chan error) int {
				t.Helper()
				for {
					var waiter int
					if err := db.QueryRowContext(ctx, `SELECT COALESCE(min(pid),0) FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid))`, blocker).Scan(&waiter); err != nil {
						t.Fatal(err)
					}
					if waiter != 0 {
						return waiter
					}
					select {
					case err := <-done:
						t.Fatal("operation bypassed row lock", err)
					case <-time.After(5 * time.Millisecond):
					}
				}
			}
			committed := scenario != "rollback"
			fault := unconfirmedRelease(t, ctx, s, committed)
			collected := make(chan error, 1)
			go func() {
				got, replay, err := fault.CompletePublicationCollection(ctx, cert, report)
				if replay || got.OperationID != "" || got.CollectedAt != nil || got.Collection != nil {
					err = errors.New("exposed unconfirmed collection")
				}
				collected <- err
			}()
			collector := waitBehind(pid, collected)
			shrink := make(chan error, 1)
			publish := make(chan error, 1)
			var next SnapshotPublication
			reduceQuota := func() {
				shrink <- s.ConfigurePublicationQuota(ctx, "admin", "project", PublicationQuota{PendingLimit: quota.PendingLimit})
			}
			replace := func() {
				var replay bool
				var err error
				next, replay, err = s.CreatePublication(ctx, "operator", "project", snap.ID, "replacement", backend)
				if replay {
					err = errors.New("unexpected replay")
				}
				publish <- err
			}
			if scenario == "publish-first" {
				go replace()
				first := waitBehind(collector, publish)
				go reduceQuota()
				waitBehind(first, shrink)
			} else {
				go reduceQuota()
				first := waitBehind(collector, shrink)
				go replace()
				waitBehind(first, publish)
			}
			if !remoteHeld(t, db, ctx, p.ID) {
				t.Fatal("released uncommitted reservation")
			}
			if err := gate.Rollback(); err != nil {
				t.Fatal(err)
			}
			if err := <-collected; !errors.Is(err, errReleaseCommit) {
				t.Fatal("collection", err)
			}
			shrinkErr, publishErr := <-shrink, <-publish
			if remoteHeld(t, db, ctx, p.ID) == committed {
				t.Fatal("wrong original reservation")
			}
			// Check both legal serialization outcomes without assuming FIFO.
			switch {
			case !committed:
				if !errors.Is(shrinkErr, ErrConflict) || !errors.Is(publishErr, ErrQuotaExceeded) || next.ID != "" {
					t.Fatal("rollback", shrinkErr, publishErr)
				}
			case shrinkErr == nil:
				if !errors.Is(publishErr, ErrQuotaExceeded) || next.ID != "" {
					t.Fatal("published despite zero quota", publishErr)
				}
				t.Log("quota reduction won")
				quota.RemoteMiB = 0
			default:
				if !errors.Is(shrinkErr, ErrConflict) || publishErr != nil || next.ID == "" || next.ID == p.ID || next.RemoteMiB != p.RemoteMiB || !remoteHeld(t, db, ctx, next.ID) {
					t.Fatal("replacement", shrinkErr, publishErr)
				}
				t.Log("replacement won")
			}
			got, replay, err := s.CompletePublicationCollection(ctx, cert, report)
			if err != nil || replay != committed || got.OperationID != tomb.OperationID || got.CollectedAt == nil {
				t.Fatal("confirmed retry", replay, err)
			}
			var stored PublicationQuota
			if err := db.QueryRowContext(ctx, `SELECT remote_mib,pending_limit FROM snapshot_publication_quotas WHERE project_id='project'`).Scan(&stored.RemoteMiB, &stored.PendingLimit); err != nil || stored != quota {
				t.Fatal("stored quota", stored, err)
			}
			// The retry must leave exactly the winner's remote charge, staging
			// reservation and source reference, or none if no publish succeeded.
			var intact bool
			if err := db.QueryRowContext(ctx, `SELECT
				NOT EXISTS (SELECT FROM snapshot_publication_reservations
					WHERE (remote_released_at IS NULL) <> (publication_id=$1)
					OR (staging_released_at IS NULL) <> (publication_id=$1))
				AND NOT EXISTS (SELECT FROM snapshot_transfer_references
					WHERE (released_at IS NULL) <> (publication_id=$1))
				AND ($1='' OR EXISTS (SELECT FROM snapshot_publication_reservations r
					JOIN snapshot_transfer_references f USING (publication_id)
					WHERE r.publication_id=$1 AND r.remote_mib=$2))`, next.ID, p.RemoteMiB).Scan(&intact); err != nil || !intact {
				t.Fatal("wrong holds after confirmed retry", err)
			}
		})
	}
}
