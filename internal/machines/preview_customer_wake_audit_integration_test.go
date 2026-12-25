//go:build integration

package machines

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCustomerWakeProofExpiryBehindAuditLock(t *testing.T) {
	t.Run("proof_first", func(t *testing.T) { testCustomerWakeAuditExpiry(t, false) })
	t.Run("tie", func(t *testing.T) { testCustomerWakeAuditExpiry(t, true) })
}

func testCustomerWakeAuditExpiry(t *testing.T, tie bool) {
	t.Helper()
	s, db, ctx, p, c, cp := idleSuspendedFixture(t)
	// Exercise the wake transaction directly. Seed an immutable proof with
	// a short remaining lifetime and optionally align the session expiry.
	a := customerPreviewFixtureAssignment([32]byte{1}, "https://example.com", "https://shared.example.net", execProject, "https://apps.example.org", 0)
	b := customerReservation{BindingID: strings.Repeat("3", 32), Generation: 1}
	commitment := a.commitment(b.BindingID)
	receipt := [32]byte{2}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO preview_customer_sites(registration,project_id,installation) VALUES($1,$2,$3)", a.Registration, execProject, a.Installation[:])
	exec(`INSERT INTO preview_customer_reservations
 (binding_id,project_id,installation,registration,generation,origin,actor_id,assignment_hash)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8)`, b.BindingID, execProject, a.Installation[:], a.Registration, b.Generation, a.Origin, p.User.ID, commitment[:])

	gate, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer gate.Rollback()
	var pid int
	if err := gate.QueryRowContext(ctx, "SELECT pg_backend_pid() FROM audit_chain_head FOR UPDATE").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	var expiry time.Time
	err = db.QueryRowContext(ctx, `WITH challenge AS (
 INSERT INTO preview_customer_challenges(binding_id,actor_id,issued_at,expires_at,challenge_hash)
 SELECT $1,$2,ts,ts+3,$3 FROM (SELECT floor(extract(epoch FROM clock_timestamp()))::bigint AS ts) t
 RETURNING binding_id,actor_id,issued_at,expires_at)
 INSERT INTO preview_customer_proofs(binding_id,actor_id,observed_at,verified_at,receipt_digest,issued_at,expires_at)
 SELECT binding_id,actor_id,issued_at,issued_at,$4,issued_at,expires_at FROM challenge
 RETURNING to_timestamp(expires_at)`, b.BindingID, p.User.ID, commitment[:], receipt[:]).Scan(&expiry)
	if err != nil {
		t.Fatal(err)
	}
	want := ErrConflict
	if tie {
		exec("UPDATE auth_sessions SET expires_at=$2 WHERE id=$1", p.SessionID, expiry)
		want = ErrUnauthorized
	}
	preview := &customerWake{key: "expiry", host: strings.Repeat("a", 32) + ".apps.example.org", port: 8080, proof: customerRouteProof{a, b, receipt}}
	type answer struct {
		wake WakeResult
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		v, err := s.wake(ctx, p, execProject, c.MachineID, preview)
		done <- answer{v, err}
	}()
	for {
		var waiting, live bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid))),
 clock_timestamp() < $2::timestamptz`, pid, expiry).Scan(&waiting, &live)
		if err != nil || !live {
			t.Fatal("wake must queue before proof expiry", err)
		}
		if waiting {
			break
		}
		select {
		case early := <-done:
			t.Fatal("wake missed audit lock", early.wake.Status, early.err)
		case <-time.After(5 * time.Millisecond):
		}
	}
	exec(`SELECT pg_sleep(GREATEST(0,EXTRACT(EPOCH FROM $1::timestamptz-clock_timestamp()))+0.01)`, expiry)
	if err := gate.Commit(); err != nil {
		t.Fatal(err)
	}
	got := <-done
	if !errors.Is(got.err, want) || !reflect.ValueOf(got.wake).IsZero() {
		t.Fatal("expired customer proof", got.wake.Status, got.err)
	}
	var intact bool
	err = db.QueryRowContext(ctx, `SELECT c.state='suspended' AND c.resume_operation_id IS NULL
 AND i.wake_checkpoint_id IS NULL AND i.wake_operation_id IS NULL AND i.suspension_reason='idle'
 AND EXISTS(SELECT FROM auth_sessions WHERE id=$3 AND revoked_at IS NULL AND
   CASE WHEN $4::boolean THEN expires_at=$5 AND expires_at<=clock_timestamp() ELSE expires_at>clock_timestamp() END)
 AND EXISTS(SELECT FROM machine_checkpoint_reservations WHERE checkpoint_id=c.id AND released_at IS NULL)
 AND NOT EXISTS(SELECT FROM audit_events WHERE target_id=c.machine_id AND action='machine.resume')
 AND NOT EXISTS(SELECT FROM operations WHERE project_id=$1 AND action='machine.resume')
 FROM machine_checkpoints c JOIN machine_idle_policies i ON i.machine_id=c.machine_id WHERE c.id=$2`, execProject, cp.ID, p.SessionID, tie, expiry).Scan(&intact)
	if err != nil || !intact {
		t.Fatal("unexpected session expiry or wake changed suspension", err)
	}
}
