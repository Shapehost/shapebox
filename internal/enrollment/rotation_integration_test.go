//go:build integration

package enrollment

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"sync"
	"testing"
	"time"
)

func enrolled(t *testing.T) (*Store, *sql.DB, context.Context, Ticket, []byte, Identity) {
	t.Helper()
	s, db, ctx := fixture(t)
	ticket, err := s.Issue(ctx, "admin", "pool", "rotation", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request := csr(t)
	identity, err := s.Redeem(ctx, ticket.Token, request)
	if err != nil {
		t.Fatal(err)
	}
	return s, db, ctx, ticket, request, identity
}
func TestRotationReplayOverlapAckAndSequence(t *testing.T) {
	s, _, ctx, ticket, originalCSR, original := enrolled(t)
	old := leaf(t, original)
	request := csr(t)
	rotated, err := s.Rotate(ctx, old, "rotate-one", request)
	if err != nil {
		t.Fatal(err)
	}
	fresh := leaf(t, rotated)
	if rotated.NodeID != original.NodeID || rotated.Pool != original.Pool || bytes.Equal(rotated.CertificatePEM, original.CertificatePEM) {
		t.Fatal("rotation changed node or reused certificate")
	}
	for _, presented := range []*x509.Certificate{old, fresh} {
		replayed, err := s.Rotate(ctx, presented, "rotate-one", request)
		if err != nil || !bytes.Equal(replayed.CertificatePEM, rotated.CertificatePEM) {
			t.Fatal("exact replay failed", err)
		}
	}
	if _, err = s.Rotate(ctx, old, "rotate-one", csr(t)); !errors.Is(err, ErrConflict) {
		t.Fatal("different CSR replay accepted", err)
	}
	if _, err = s.Rotate(ctx, fresh, "parallel", csr(t)); !errors.Is(err, ErrConflict) {
		t.Fatal("parallel pending rotation accepted", err)
	}
	if _, err = s.Heartbeat(ctx, old, 1, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Heartbeat(ctx, fresh, 1, []byte(`{}`)); !errors.Is(err, ErrStaleSequence) {
		t.Fatal("sequence reset on rotation")
	}
	if _, err = s.Heartbeat(ctx, fresh, 2, []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if err = s.AcknowledgeRotation(ctx, old, "rotate-one"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("old identity acknowledged", err)
	}
	if err = s.AcknowledgeRotation(ctx, fresh, "rotate-one"); err != nil {
		t.Fatal(err)
	}
	if err = s.AcknowledgeRotation(ctx, fresh, "rotate-one"); err != nil {
		t.Fatal("ack replay failed", err)
	}
	if _, err = s.Heartbeat(ctx, old, 3, []byte(`{}`)); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("retired identity heartbeats")
	}
	if _, err = s.Redeem(ctx, ticket.Token, originalCSR); !errors.Is(err, ErrUnavailable) {
		t.Fatal("retired enrollment certificate replayed", err)
	}
	if _, err = s.Rotate(ctx, fresh, "second", csr(t)); err != nil {
		t.Fatal("next acknowledged rotation failed", err)
	}
	if err = s.Revoke(ctx, "admin", original.NodeID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Heartbeat(ctx, fresh, 3, []byte(`{}`)); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revocation missed overlap")
	}
}
func TestRotationConcurrentReceiptAndRollback(t *testing.T) {
	s, db, ctx, _, _, original := enrolled(t)
	old := leaf(t, original)
	request := csr(t)
	type answer struct {
		id  Identity
		err error
	}
	answers := make(chan answer, 3)
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); id, err := s.Rotate(ctx, old, "same", request); answers <- answer{id, err} }()
	}
	wg.Wait()
	close(answers)
	var first Identity
	for a := range answers {
		if a.err != nil {
			t.Fatal(a.err)
		}
		if first.NodeID == "" {
			first = a.id
		}
		if !bytes.Equal(first.CertificatePEM, a.id.CertificatePEM) {
			t.Fatal("concurrent replay changed certificate")
		}
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM node_rotation_receipts").Scan(&count); err != nil || count != 1 {
		t.Fatal("duplicate receipt", err)
	}
	fresh := leaf(t, first)
	if err := s.AcknowledgeRotation(ctx, fresh, "same"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "ALTER TABLE node_rotation_receipts ADD CONSTRAINT inject_failure CHECK(rotation_key <> 'rollback')"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rotate(ctx, fresh, "rollback", csr(t)); err == nil {
		t.Fatal("expected receipt failure")
	}
	if _, err := s.Heartbeat(ctx, fresh, 1, []byte(`{}`)); err != nil {
		t.Fatal("rollback lost previous active identity", err)
	}
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM node_certificates WHERE status='active'").Scan(&count); err != nil || count != 1 {
		t.Fatal("rollback left active identity mismatch", err)
	}
}
func TestOverlapExpiresDuringNodeLockWait(t *testing.T) {
	s, db, ctx, _, _, original := enrolled(t)
	old := leaf(t, original)
	request := csr(t)
	rotated, err := s.Rotate(ctx, old, "expiry", request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE node_certificates SET overlap_until=clock_timestamp()+interval '2 seconds' WHERE node_id=$1 AND status='overlap'", original.NodeID); err != nil {
		t.Fatal(err)
	}
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	var id string
	if err = holder.QueryRowContext(ctx, "SELECT id FROM nodes WHERE id=$1 FOR UPDATE", original.NodeID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	var holderPID int
	if err = holder.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&holderPID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, e := s.Heartbeat(ctx, old, 1, []byte(`{}`)); done <- e }()
	deadline := time.Now().Add(time.Second)
	for {
		var waiting bool
		// Only this fixture's backends, blocked by the holder: another test
		// process's heartbeat waiting on its own node row must not count.
		if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND application_name=current_setting('application_name') AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%nodes%' AND query NOT LIKE '%pg_stat_activity%')`, holderPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no heartbeat lock wait")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for {
		var expired bool
		if err = holder.QueryRowContext(ctx, "SELECT overlap_until<=clock_timestamp() FROM node_certificates WHERE node_id=$1 AND status='overlap'", id).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		if expired {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err = holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if !errors.Is(err, ErrUnauthorized) {
			t.Fatal("expired overlap accepted", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if _, err = s.Rotate(ctx, old, "expiry", request); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("expired overlap replay accepted", err)
	}
	if err = s.AcknowledgeRotation(ctx, leaf(t, rotated), "expiry"); err != nil {
		t.Fatal("new certificate failed recovery acknowledgement", err)
	}
}
func TestConcurrentDistinctRotationsHaveOneWinner(t *testing.T) {
	s, db, ctx, _, _, original := enrolled(t)
	old := leaf(t, original)
	a, b := csr(t), csr(t)
	type attempt struct {
		key string
		csr []byte
	}
	failures := make(chan error, 2)
	var wg sync.WaitGroup
	for _, item := range []attempt{{"first", a}, {"second", b}} {
		wg.Add(1)
		go func(item attempt) { defer wg.Done(); _, err := s.Rotate(ctx, old, item.key, item.csr); failures <- err }(item)
	}
	wg.Wait()
	close(failures)
	success, rejected := 0, 0
	for err := range failures {
		if err == nil {
			success++
		} else if errors.Is(err, ErrUnavailable) || errors.Is(err, ErrConflict) {
			rejected++
		} else {
			t.Fatal(err)
		}
	}
	if success != 1 || rejected != 1 {
		t.Fatalf("success=%d rejected=%d", success, rejected)
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM node_rotation_receipts WHERE acknowledged_at IS NULL").Scan(&count); err != nil || count != 1 {
		t.Fatal("parallel pending receipts", err)
	}
}
