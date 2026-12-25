//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// While the source is offline, a fresh target grant must wait for an
// in-flight staging release. After rollback the same import still needs a ready target.
func TestPublicationRestoreWaitsForTargetHold(t *testing.T) {
	for _, scenario := range []string{"rollback", "commit", "heartbeat_expired"} {
		t.Run(scenario, func(t *testing.T) { checkRestoreHold(t, scenario) })
	}
}

func checkRestoreHold(t *testing.T, scenario string) {
	s, db, ctx, _, snap, p, backend := publicationRestoreFixture(t)
	cert := addRestoreTarget(t, s, db, ctx, snap, "node-b", "bb")
	if _, err := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '1 hour' WHERE id=$1`, p.NodeID); err != nil {
		t.Fatal(err)
	}
	m, replay, err := s.RestorePublication(ctx, "operator", "project", p.ID, "target-hold", backend)
	if err != nil || replay || m.NodeID != "node-b" {
		t.Fatal("target placement", err)
	}
	c, err := s.NextCommand(ctx, cert)
	if err != nil || c == nil || c.MachineID != m.ID || c.PublicationRestore == nil {
		t.Fatal("target command", err)
	}
	if _, err := s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); err != nil {
		t.Fatal(err)
	}
	wait, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	gate, err := db.BeginTx(wait, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	var owner int
	if err := gate.QueryRowContext(wait, `UPDATE publication_restore_references SET released_at=clock_timestamp()
 WHERE operation_id=$1 AND released_at IS NULL RETURNING pg_backend_pid()`, c.OperationID).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	authorize := func() error {
		g, err := s.AuthorizePublicationRestore(wait, cert, c.OperationID, c.SHA256(), executiongrant.PublicationRestoreWriteScope, backend)
		if err == nil {
			err = executiongrant.VerifyPublicationRestoreFor(s.signer.PublicKey(), g, executiongrant.PublicationRestoreWriteScope, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now())
		} else if g.Signature != "" {
			err = errors.New("refusal returned signature")
		}
		return err
	}
	if scenario == "heartbeat_expired" {
		if _, err := db.ExecContext(wait, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()-interval '117 seconds' WHERE id=$1`, c.NodeID); err != nil {
			t.Fatal(err)
		}
	}
	done := make(chan error, 1)
	go func() { done <- authorize() }()
	waitFor := func(blocker int, result <-chan error) int {
		t.Helper()
		for {
			var pid int
			if err := db.QueryRowContext(wait, `SELECT COALESCE(min(pid),0) FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid))`, blocker).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			if pid != 0 {
				return pid
			}
			select {
			case err := <-result:
				t.Fatal("returned before lock wait", err)
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	grantPID := waitFor(owner, done)
	if scenario == "heartbeat_expired" {
		// The grant passed initial admission and is blocked on the staging
		// reference. Observe expiry on the database clock before releasing it.
		for {
			var expired bool
			if err := db.QueryRowContext(wait, `SELECT state <> 'Ready' FROM node_inventory WHERE id=$1`, c.NodeID).Scan(&expired); err != nil {
				t.Fatal(err)
			}
			if expired {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if err := gate.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrNoCapacity) {
			t.Fatal("grant after target heartbeat expired", err)
		}
		if !restoreHoldsHeld(t, db, m.ID) || !remoteHeld(t, db, ctx, p.ID) {
			t.Fatal("expired target lost restore or publication charges")
		}
		if _, err := db.ExecContext(wait, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, c.NodeID); err != nil {
			t.Fatal(err)
		}
		if err := authorize(); err != nil {
			t.Fatal("grant after target heartbeat refreshed", err)
		}
		return
	}
	// Abort needs the quota row already held by the grant. Observe
	// that wait before letting the grant see the settled reference.
	commit := scenario == "commit"
	abortDone := make(chan error, 1)
	go func() {
		_, _, err := s.AbortPublicationRestore(wait, "operator", "project", m.ID, "queued-abort")
		abortDone <- err
	}()
	waitFor(grantPID, abortDone)
	if commit {
		err = gate.Commit()
	} else {
		err = gate.Rollback()
	}
	if err != nil {
		t.Fatal(err)
	}
	if err = <-done; commit && !errors.Is(err, ErrConflict) || !commit && err != nil {
		t.Fatalf("release commit=%t: %v", commit, err)
	}
	if err = <-abortDone; commit && !errors.Is(err, ErrConflict) || !commit && err != nil {
		t.Fatalf("queued abort after commit=%t: %v", commit, err)
	}
	if commit {
		if restoreAbortCount(t, db, c.OperationID) != 0 {
			t.Fatal("released reference created abort intent")
		}
	} else {
		if !restoreHoldsHeld(t, db, m.ID) {
			t.Fatal("queued abort released charges before cleanup")
		}
		if grant, err := s.AuthorizePublicationRestore(ctx, cert, c.OperationID, c.SHA256(), executiongrant.PublicationRestoreSealScope, backend); !errors.Is(err, ErrConflict) || grant.Signature != "" {
			t.Fatal("seal after queued abort", err)
		}
		released, receipt := releaseRestoreAbort(t, s, cert, c)
		replay, err := s.CompletePublicationRestoreAbort(ctx, cert, receipt)
		if err != nil || replay.State != "released" || replay.ReleasedAt == nil || released.ReleasedAt == nil || !replay.ReleasedAt.Equal(*released.ReleasedAt) {
			t.Fatal("cleanup replay", err)
		}
	}
	var settled bool
	if err := db.QueryRowContext(ctx, `SELECT f.released_at IS NOT NULL AND (r.released_at IS NULL)=$2
 FROM publication_restore_references f JOIN machine_reservations r USING(machine_id)
 WHERE f.operation_id=$1`, c.OperationID, commit).Scan(&settled); err != nil || !settled {
		t.Fatal("unexpected target charges", err)
	}
	if !remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("lost remote publication charge")
	}
}
