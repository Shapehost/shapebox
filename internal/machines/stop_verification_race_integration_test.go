//go:build integration

package machines

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestStopVerificationApprovalInterleavings(t *testing.T) {
	for _, tc := range []struct {
		name, gate string
		commit     bool
		want       error
	}{
		{"rollback_before_ack", "ack", false, errReleaseCommit},
		{"lost_commit_ack", "ack", true, errReleaseCommit},
		{"cancel_machine", "machine", false, context.Canceled},
		{"cancel_reservation", "reservation", false, context.Canceled},
		{"cancel_node", "node", false, context.Canceled},
		{"approval_first", "machine", false, nil},
		{"observation_first", "machine", false, ErrConflict},
		{"reservation_rollback", "reservation", false, nil},
		{"reservation_commit", "reservation", true, ErrConflict},
		{"revocation_rollback", "node", false, nil},
		{"revocation_commit", "node", true, ErrUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, db, parent, cert, c := observationFixture(t)
			auditSigner(t, s)
			running := runtimeReport(c, "running", true)
			if _, _, err := s.ObserveRuntime(parent, cert, running); err != nil {
				t.Fatal(err)
			}
			stop, _, err := s.Stop(parent, "operator", "project", c.MachineID, "stop-verification")
			if err != nil {
				t.Fatal(err)
			}
			stopped := shutdownObservation(t, c, running, stop.OperationID)
			request := executiongrant.StopVerificationRequest{
				NodeID: c.NodeID, NodeGenerationSHA256: c.NodeGeneration, OperationID: c.OperationID,
				CommandSHA256: c.SHA256(), StopOperationID: stop.OperationID,
				ShutdownRequestSHA256: stopped.Status.Shutdown.RequestSHA256, Challenge: strings.Repeat("d", 64),
			}
			ctx, cancel := context.WithTimeout(parent, 10*time.Second)
			defer cancel()
			approve := func(store *Store) error {
				got, err := store.approveStopVerification(ctx, cert, request)
				if err != nil {
					if got != (executiongrant.StopVerificationApproval{}) {
						return errors.New("approval escaped despite error")
					}
					return err
				}
				return executiongrant.VerifyStopVerification(s.signer.PublicKey(), got, request, time.Now())
			}
			if tc.gate == "ack" {
				if err := approve(unconfirmedRelease(t, ctx, s, tc.commit)); !errors.Is(err, errReleaseCommit) {
					t.Fatal("expected missing commit acknowledgement", err)
				}
				// Signing alone does not consume the helper's challenge.
				if err := approve(s); err != nil {
					t.Fatal("same pending request after unconfirmed commit", err)
				}
				return
			}

			var workers sync.WaitGroup
			defer workers.Wait()
			gate, err := db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Rollback()
			stmt, id := "SELECT pg_backend_pid() FROM machines WHERE id=$1 FOR UPDATE", c.MachineID
			switch tc.gate {
			case "reservation":
				stmt = "UPDATE machine_reservations SET disk_mib=disk_mib+1 WHERE machine_id=$1 RETURNING pg_backend_pid()"
			case "node":
				stmt, id = "UPDATE nodes SET revoked_at=clock_timestamp() WHERE id=$1 RETURNING pg_backend_pid()", c.NodeID
			}
			var owner int
			if err := gate.QueryRowContext(ctx, stmt, id).Scan(&owner); err != nil {
				t.Fatal(err)
			}
			// Only start the next transaction once PostgreSQL confirms the
			// expected dependency within this fixture's connection pool.
			queue := func(blocker int, action func() error) (int, <-chan error) {
				t.Helper()
				done := make(chan error, 1)
				workers.Go(func() { done <- action() })
				for {
					var pid int
					if err := db.QueryRowContext(ctx, `SELECT COALESCE(min(pid),0) FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND wait_event_type='Lock'
 AND $1=ANY(pg_blocking_pids(pid))`, blocker).Scan(&pid); err != nil {
						t.Fatal("waiting for lock dependency", err)
					}
					if pid != 0 {
						return pid, done
					}
					select {
					case err := <-done:
						t.Fatal("transaction returned before lock wait", err)
					default:
					}
				}
			}
			if tc.want == context.Canceled {
				// Cancel only the caller after PostgreSQL proves the wait.
				// Keep the blocking transaction open until the caller returns.
				caller, interrupt := context.WithCancel(ctx)
				defer interrupt()
				_, done := queue(owner, func() error {
					got, err := s.approveStopVerification(caller, cert, request)
					if got != (executiongrant.StopVerificationApproval{}) {
						return errors.New("approval escaped cancellation")
					}
					return err
				})
				interrupt()
				select {
				case err := <-done:
					if !errors.Is(err, context.Canceled) {
						t.Fatal("blocked approval cancellation", err)
					}
				case <-ctx.Done():
					t.Fatal("approval did not return while blocked")
				}
				if err := gate.Rollback(); err != nil {
					t.Fatal(err)
				}
				requirePendingStopHeld(t, ctx, db, c, stop)
				if err := approve(s); err != nil {
					t.Fatal("same pending request after caller cancellation", err)
				}
				requirePendingStopHeld(t, ctx, db, c, stop)
				return
			}
			verify := func() error { return approve(s) }
			if tc.gate != "machine" {
				_, done := queue(owner, verify)
				if tc.commit {
					err = gate.Commit()
				} else {
					err = gate.Rollback()
				}
				if err != nil {
					t.Fatal(err)
				}
				if err := <-done; !errors.Is(err, tc.want) {
					t.Fatalf("approval returned %v, want %v", err, tc.want)
				}
				return
			}

			observe := func() error {
				receipt, replay, err := s.ObserveRuntime(ctx, cert, stopped)
				if err != nil {
					return err
				}
				if replay || !receipt.Applied || receipt.ObservedState != "stopped" {
					return errors.New("expected first applied stopped observation")
				}
				return nil
			}
			// The first operation holds the authenticated node while it
			// waits on the machine. The second must wait on that node.
			first, second := verify, observe
			if tc.want == ErrConflict {
				first, second = observe, verify
			}
			pid, approved := queue(owner, first)
			_, observed := queue(pid, second)
			if tc.want == ErrConflict {
				approved, observed = observed, approved
			}
			if err := gate.Rollback(); err != nil {
				t.Fatal(err)
			}
			if err := <-observed; err != nil {
				t.Fatal(err)
			}
			if err := <-approved; !errors.Is(err, tc.want) {
				t.Fatalf("approval returned %v, want %v", err, tc.want)
			}
			if err := approve(s); !errors.Is(err, ErrConflict) {
				t.Fatal("approval after stopped observation", err)
			}
			input := StopResult{StopOperationID: stop.OperationID, CommandSHA256: c.SHA256(), Status: stopped.Status}
			completed, replay, err := s.CompleteStop(ctx, cert, input)
			if err != nil || replay || completed.OperationID != stop.OperationID || !completed.ComputeReleased || !completed.ReservationsHeld {
				t.Fatal("first stop completion", err)
			}
			if again, replay, err := s.CompleteStop(ctx, cert, input); err != nil || !replay || again != completed {
				t.Fatal("stop completion replay changed", err)
			}
			if ordinary, err := s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256()); err != nil || ordinary.StopOperationID != stop.OperationID {
				t.Fatal("ordinary stop replay", err)
			}
		})
	}
}
