//go:build integration

package machines

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
)

// Move the overlap deadline across database time only after PostgreSQL
// confirms the grant has passed identity verification and is blocked.
// A pending cleanup must remain available to an authenticated caller.
func TestCleanupGrantOverlapExpiry(t *testing.T) {
	for _, action := range []string{"stop", "delete"} {
		for _, row := range []string{"machine", "operation"} {
			t.Run(action+"_"+row, func(t *testing.T) {
				s, db, ctx, cert, c, _ := deletionFixture(t)
				var operation string
				if action == "stop" {
					d, _, err := s.Stop(ctx, "operator", "project", c.MachineID, "stop")
					if err != nil {
						t.Fatal(err)
					}
					operation = d.OperationID
				} else {
					d, _, err := s.Delete(ctx, "operator", "project", c.MachineID, "delete")
					if err != nil {
						t.Fatal(err)
					}
					operation = d.OperationID
				}
				authorize := func() cleanupGrantResult {
					if action == "stop" {
						a, err := s.AuthorizeStop(ctx, cert, c.OperationID, c.SHA256())
						return cleanupGrantResult{a.StopOperationID, a.Grant, err}
					}
					a, err := s.AuthorizeDelete(ctx, cert, c.OperationID, c.SHA256())
					return cleanupGrantResult{a.DeleteOperationID, a.Grant, err}
				}
				checkCleanupGrantExpiry(t, db, ctx, cert, row, c.MachineID, operation, operation, authorize)
			})
		}
	}
}

func TestPublicationRestoreAbortOverlapExpiry(t *testing.T) {
	for _, row := range []string{"machine", "operation"} {
		t.Run(row, func(t *testing.T) {
			s, db, ctx, cert, _, p, backend := publicationRestoreFixture(t)
			m, _, err := s.RestorePublication(ctx, "operator", "project", p.ID, "restore", backend)
			if err != nil {
				t.Fatal(err)
			}
			a, _, err := s.AbortPublicationRestore(ctx, "operator", "project", m.ID, "abort")
			if err != nil {
				t.Fatal(err)
			}
			if _, err = s.DrainPublicationRestoreAbort(ctx, cert, a.Abort); err != nil {
				t.Fatal(err)
			}
			// The pending restore operation is locked before signing for its abort.
			checkCleanupGrantExpiry(t, db, ctx, cert, row, m.ID, m.OperationID, a.Abort.AbortOperationID, func() cleanupGrantResult {
				g, err := s.AuthorizePublicationRestoreAbort(ctx, cert, a.Abort)
				return cleanupGrantResult{g.Payload.OperationID, g, err}
			})
		})
	}
}

type cleanupGrantResult struct {
	id    string
	grant executiongrant.Grant
	err   error
}

func checkCleanupGrantExpiry(t *testing.T, db *sql.DB, ctx context.Context, cert *x509.Certificate, row, machineID, lockedOperation, operation string, authorize func() cleanupGrantResult) {
	t.Helper()
	fingerprint := sha256.Sum256(cert.Raw)
	if _, err := db.ExecContext(ctx, `UPDATE node_certificates SET status='overlap',overlap_until=clock_timestamp()+interval '5 minutes' WHERE fingerprint=$1`, fingerprint[:]); err != nil {
		t.Fatal(err)
	}
	if got := authorize(); got.err != nil || got.id != operation || got.grant == (executiongrant.Grant{}) {
		t.Fatal("valid overlap refused", got.err)
	}

	gate, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	query, id := "SELECT pg_backend_pid() FROM machines WHERE id=$1 FOR UPDATE", machineID
	if row == "operation" {
		query, id = "SELECT pg_backend_pid() FROM operations WHERE id=$1 FOR UPDATE", lockedOperation
	}
	var pid int
	if err := gate.QueryRowContext(ctx, query, id).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan cleanupGrantResult, 1)
	go func() { done <- authorize() }()
	for {
		var blocked bool
		if err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case got := <-done:
			t.Fatal("grant returned before lock wait", got.err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	var ended bool
	if err := gate.QueryRowContext(ctx, `UPDATE node_certificates SET overlap_until=clock_timestamp()-interval '1 second'
 WHERE fingerprint=$1 AND status='overlap' AND overlap_until>clock_timestamp() RETURNING overlap_until<=clock_timestamp()`, fingerprint[:]).Scan(&ended); err != nil || !ended {
		t.Fatal("expire overlap", err)
	}
	if err := gate.Commit(); err != nil {
		t.Fatal(err)
	}
	if got := <-done; !errors.Is(got.err, ErrUnauthorized) || got.id != "" || got.grant != (executiongrant.Grant{}) {
		t.Fatal("expired overlap must return no authority", got.err)
	}
	if _, err := db.ExecContext(ctx, `UPDATE node_certificates SET status='active',overlap_until=NULL WHERE fingerprint=$1`, fingerprint[:]); err != nil {
		t.Fatal(err)
	}
	if got := authorize(); got.err != nil || got.id != operation || got.grant == (executiongrant.Grant{}) {
		t.Fatal("cleanup retry refused", got.err)
	}
}
