//go:build integration

package machines

import (
	"errors"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"strings"
	"testing"
	"time"
)

func TestStartGrantRequiresFreshAuthorityAndReceipt(t *testing.T) {
	for _, reason := range []string{"policy", "generation", "maintenance", "revoked"} {
		t.Run(reason, func(t *testing.T) {
			s, db, ctx, policy := admissionFixture(t)
			template := admissionTemplate(t, s, ctx, policy)
			cert := deliveryCert(t, db, ctx, "node-a")
			m, _, e := s.Create(ctx, "operator", "project", strings.Repeat("2", 32), template.ID)
			if e != nil {
				t.Fatal(e)
			}
			c, e := s.NextCommand(ctx, cert)
			if e != nil || c == nil {
				t.Fatal(c, e)
			}
			if _, e = s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); e == nil {
				t.Fatal("unsigned authorization enabled")
			}
			key, e := executiongrant.GenerateKey()
			if e != nil {
				t.Fatal(e)
			}
			signer, e := executiongrant.NewSigner(key)
			if e != nil {
				t.Fatal(e)
			}
			s = NewStoreWithSigner(db, signer)
			if _, e = s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); e == nil {
				t.Fatal("unreceived command authorized")
			}
			if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
				t.Fatal(e)
			}
			grant, e := s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256())
			if e != nil {
				t.Fatal(e)
			}
			if e = executiongrant.VerifyFor(signer.PublicKey(), grant, c.SHA256(), c.NodeID, c.NodeGeneration, c.OperationID, time.Now()); e != nil {
				t.Fatal(e)
			}
			if _, e = s.AuthorizeStart(ctx, cert, c.OperationID, strings.Repeat("0", 64)); e == nil {
				t.Fatal("wrong hash authorized")
			}
			switch reason {
			case "policy":
				_, e = db.ExecContext(ctx, `UPDATE node_artifact_policies SET revoked_at=clock_timestamp()`)
			case "generation":
				_, e = db.ExecContext(ctx, `UPDATE nodes SET reported_generation=repeat('f',64)`)
			case "maintenance":
				_, e = db.ExecContext(ctx, `UPDATE node_capacities SET maintenance=true`)
			case "revoked":
				_, e = db.ExecContext(ctx, `UPDATE nodes SET revoked_at=clock_timestamp(),state='Revoked'`)
			}
			if e != nil {
				t.Fatal(e)
			}
			if reason != "revoked" {
				if _, e = s.AckCommand(ctx, cert, c.OperationID, c.SHA256()); e != nil {
					t.Fatal("historical receipt unexpectedly denied", e)
				}
			}
			if _, e = s.AuthorizeStart(ctx, cert, c.OperationID, c.SHA256()); e == nil {
				t.Fatal("stale authority granted start")
			}
			var pending bool
			if e = db.QueryRowContext(ctx, `SELECT m.observed_state='pending' AND o.status='pending' AND r.released_at IS NULL FROM machines m JOIN operations o ON o.id=m.operation_id JOIN machine_reservations r ON r.machine_id=m.id WHERE m.id=$1`, m.ID).Scan(&pending); e != nil || !pending {
				t.Fatal("grant changed runtime state or released reservation", e)
			}
		})
	}
}

func TestStartGrantWaitsForRunningObservation(t *testing.T) {
	s, db, ctx, cert, c := observationFixture(t)
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	signed := NewStoreWithSigner(db, signer)
	digest := c.SHA256()
	ack, err := s.AckCommand(ctx, cert, c.OperationID, digest)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signed.AuthorizeStart(ctx, cert, c.OperationID, digest); err != nil {
		t.Fatal("pending start refused", err)
	}

	// Park ObserveRuntime on the machine while it holds the node. The
	// concurrent grant can still see pending until the observation commits.
	gate, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	var pid int
	if err := gate.QueryRowContext(ctx, "SELECT pg_backend_pid() FROM machines WHERE id=$1 FOR UPDATE", c.MachineID).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	waiter := func(blocker int, done <-chan struct{}) int {
		t.Helper()
		for {
			var waiting int
			if err := db.QueryRowContext(ctx, `SELECT COALESCE(min(pid),0) FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid))`, blocker).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting != 0 {
				return waiting
			}
			select {
			case <-done:
				t.Fatal("contender returned before waiting for backend", blocker)
			case <-time.After(5 * time.Millisecond):
			}
		}
	}
	report := runtimeReport(c, "running", true)
	observed := make(chan struct{})
	var receipt ObservationReceipt
	var replay bool
	var observeErr error
	go func() {
		defer close(observed)
		receipt, replay, observeErr = s.ObserveRuntime(ctx, cert, report)
	}()
	observer := waiter(pid, observed)
	authorized := make(chan struct{})
	var grant executiongrant.Grant
	var grantErr error
	go func() {
		defer close(authorized)
		grant, grantErr = signed.AuthorizeStart(ctx, cert, c.OperationID, digest)
	}()
	waiter(observer, authorized)
	if err := gate.Rollback(); err != nil {
		t.Fatal(err)
	}
	<-observed
	<-authorized
	if observeErr != nil || replay || !receipt.Applied || !receipt.ReservationsHeld || receipt.ObservedState != "running" {
		t.Fatal("observation did not settle with compute held", receipt, observeErr)
	}
	if !errors.Is(grantErr, ErrConflict) || grant != (executiongrant.Grant{}) {
		t.Fatal("start grant failed to respect committed observation", grantErr)
	}
	if again, err := s.AckCommand(ctx, cert, c.OperationID, digest); err != nil || again != ack {
		t.Fatal("historical acknowledgement changed", err)
	}
	if again, replayed, err := s.ObserveRuntime(ctx, cert, report); err != nil || !replayed || again != receipt {
		t.Fatal("observation replay changed", err)
	}
}
