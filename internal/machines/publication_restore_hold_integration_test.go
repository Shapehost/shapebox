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
// in-flight staging release. A rollback preserves the same import.
func TestPublicationRestoreWaitsForTargetHold(t *testing.T) {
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
	for _, commit := range []bool{false, true} {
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
		done := make(chan error, 1)
		go func() {
			g, err := s.AuthorizePublicationRestore(wait, cert, c.OperationID, c.SHA256(), executiongrant.PublicationRestoreWriteScope, backend)
			if err == nil {
				err = executiongrant.VerifyPublicationRestoreFor(s.signer.PublicKey(), g, executiongrant.PublicationRestoreWriteScope, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now())
			} else if g.Signature != "" {
				err = errors.New("refusal returned signature")
			}
			done <- err
		}()
		for {
			var blocked bool
			if err := db.QueryRowContext(wait, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid)))`, owner).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
			if blocked {
				break
			}
			select {
			case err := <-done:
				t.Fatal("grant returned before staging release settled", err)
			case <-time.After(5 * time.Millisecond):
			}
		}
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
	}
	if !remoteHeld(t, db, ctx, p.ID) {
		t.Fatal("lost remote publication charge")
	}
}
