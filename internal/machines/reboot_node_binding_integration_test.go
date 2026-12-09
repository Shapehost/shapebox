//go:build integration

package machines

import (
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// TestRebootAuthorizeBindsRegistrationNode (#688 review) pins the second
// identity check of authorizeReboot, which the cross-node matrix cannot reach
// (every certificate it refuses is already refused by the unlocked
// pre-check): a retirement row whose node column names another node than its
// registration is refused to that other node, so the grant is bound to the
// registration's node and not only to the row's node column.
func TestRebootAuthorizeBindsRegistrationNode(t *testing.T) {
	s, db, ctx, cert, _, command := rebootRetirementAdmitted(t)
	other := crossNodeCert(t, db, ctx)
	// The pre-check passes for the rewritten row; the registration names node-a.
	rewriteRebootNode(t, ctx, db, `machine_reboot_retirements`, `operation_id`, command.OperationID, "node-sec05")
	for name, call := range map[string]func() error{
		"authorize":         func() error { _, e := s.AuthorizeRebootRetirement(ctx, other, command.OperationID); return e },
		"prepare-authorize": func() error { _, e := s.AuthorizeRebootPreparation(ctx, other, command.OperationID); return e },
	} {
		if e := call(); !errors.Is(e, ErrUnauthorized) {
			t.Fatalf("%s: another node named by the row but not the registration: %v, want ErrUnauthorized", name, e)
		}
	}
	rewriteRebootNode(t, ctx, db, `machine_reboot_retirements`, `operation_id`, command.OperationID, "node-a")
	if _, e := s.AuthorizeRebootRetirement(ctx, cert, command.OperationID); e != nil {
		t.Fatal("own node:", e)
	}
}

// TestRebootAuthorizeRechecksIdentityUnderLock (#688 review) pins the same
// second identity check against a concurrent revocation: a revocation
// committed after the unlocked pre-check, while the request waits for the
// retirement row lock, is still refused, because authenticate locks and
// re-checks the identity before any grant is signed.
func TestRebootAuthorizeRechecksIdentityUnderLock(t *testing.T) {
	s, db, ctx, cert, _, command := rebootRetirementAdmitted(t)
	if _, e := s.AuthorizeRebootRetirement(ctx, cert, command.OperationID); e != nil {
		t.Fatal("own node before revocation:", e)
	}

	// Revocation between the unlocked pre-check and the row lock.
	hold, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Rollback()
	if _, e = hold.ExecContext(ctx, `SELECT 1 FROM machine_reboot_retirements WHERE operation_id=$1 FOR UPDATE`, command.OperationID); e != nil {
		t.Fatal(e)
	}
	done := make(chan error, 1)
	go func() {
		_, e := s.AuthorizeRebootRetirement(ctx, cert, command.OperationID)
		done <- e
	}()
	waiting := false
	for deadline := time.Now().Add(10 * time.Second); !waiting && time.Now().Before(deadline); {
		if e = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%machine_reboot_retirements%FOR UPDATE%' AND pid<>pg_backend_pid())`).Scan(&waiting); e != nil {
			t.Fatal(e)
		}
		if !waiting {
			time.Sleep(10 * time.Millisecond)
		}
	}
	if !waiting {
		t.Fatal("the own node's authorize never waited for the held retirement row lock")
	}
	if _, e = db.ExecContext(ctx, `UPDATE nodes SET state='Revoked',revoked_at=clock_timestamp() WHERE id='node-a'`); e != nil {
		t.Fatal(e)
	}
	if e = hold.Rollback(); e != nil {
		t.Fatal(e)
	}
	select {
	case e = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("authorize did not return after the lock was released")
	}
	if !errors.Is(e, ErrUnauthorized) {
		t.Fatalf("own node revoked while waiting for the row lock: %v, want ErrUnauthorized", e)
	}
}

// TestConfirmRebootRootRefusesRegistrationOfAnotherNode (#688 review) pins
// ConfirmRebootRoot's check that the decoded registration names the bound
// node, which the cross-node matrix cannot reach (its placeholder
// registration fails validation first): a registration row whose node
// column was rewritten to another node is refused to that node and stays
// unconfirmed.
func TestConfirmRebootRootRefusesRegistrationOfAnotherNode(t *testing.T) {
	s, db, ctx, _, _, input := rebootCPFixture(t)
	if e := s.RegisterRebootRoot(ctx, "admin", input); e != nil {
		t.Fatal("register", e)
	}
	other := crossNodeCert(t, db, ctx)
	r := input.Registration
	if r.NodeID != "node-a" {
		t.Fatalf("fixture registration names %q, want node-a", r.NodeID)
	}
	rewriteRebootNode(t, ctx, db, `node_recovery_registrations`, `id`, r.RegistrationID, "node-sec05")
	if e := s.ConfirmRebootRoot(ctx, other, r.RegistrationID, r.SHA256(), rebootObservation(r.CurrentGeneration)); !errors.Is(e, ErrUnauthorized) {
		t.Fatalf("another node named by the row but not the registration: %v, want ErrUnauthorized", e)
	}
	var confirmed bool
	if e := db.QueryRowContext(ctx, `SELECT node_confirmed_at IS NOT NULL FROM node_recovery_registrations WHERE id=$1`, r.RegistrationID).Scan(&confirmed); e != nil || confirmed {
		t.Fatalf("registration confirmed by another node: %v %v", confirmed, e)
	}
}

// rewriteRebootNode corrupts the node column of one reboot record, bypassing
// the immutability triggers, as a damaged or hand-edited row would.
func rewriteRebootNode(t *testing.T, ctx context.Context, db *sql.DB, table, key, id, node string) {
	t.Helper()
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, `SET LOCAL session_replication_role=replica`); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, `UPDATE `+table+` SET node_id=$2 WHERE `+key+`=$1`, id, node); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
}

// TestRebootRetirementCompleteRefusesForeignCertificateBeforeLocks (#688
// review) pins the lock order of CompleteRebootRetirement, which the
// cross-node matrix cannot observe: another node, or a never-enrolled
// certificate, naming a real retirement is refused before the project quota
// row lock, which a third connection holds.
func TestRebootRetirementCompleteRefusesForeignCertificateBeforeLocks(t *testing.T) {
	s, db, ctx, cert, _, command := rebootRetirementAdmitted(t)
	other := crossNodeCert(t, db, ctx)
	hold, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Rollback()
	if _, e = hold.ExecContext(ctx, `SELECT 1 FROM project_quotas WHERE project_id=$1 FOR UPDATE`, execProject); e != nil {
		t.Fatal(e)
	}
	requireRefusedBeforeLock(t, ctx, "the project quota row lock", cert, other, map[string]func(context.Context, *x509.Certificate) error{
		"recovery/complete": func(c context.Context, x *x509.Certificate) error {
			return s.CompleteRebootRetirement(c, x, command.OperationID, hostruntime.RebootRetirementResult{})
		},
	})
}

// TestRebootCollectionCompleteRefusesForeignCertificateBeforeLocks pins the
// lock order of CompleteRebootCollection, which takes the same project quota
// and node row locks as CompleteRebootRetirement and which the cross-node
// matrix cannot observe either: another node, or a never-enrolled
// certificate, naming a real authorized collection is refused before the
// project quota row lock, which a third connection holds. The collection's
// own node waits for that lock and, once it is released, completes.
func TestRebootCollectionCompleteRefusesForeignCertificateBeforeLocks(t *testing.T) {
	f := newRebootCollectionCP(t, false, false)
	ctx, machine := f.ctx, f.start.MachineID
	f.retire(t, machine, true)
	next := f.fresh(t, strings.Repeat("c", 32), f.input.Graph, 10*time.Minute)
	command, e := f.s.AdmitRebootCollection(ctx, "operator", execProject, machine, next.Registration.RegistrationID, "collect", true)
	if e != nil {
		t.Fatal("admit collection", e)
	}
	current := f.input.Registration.CurrentGeneration
	if _, e = f.s.AuthorizeRebootCollection(ctx, f.cert, command.OperationID, rebootObservation(current)); e != nil {
		t.Fatal("authorize collection", e)
	}
	receipt := collectionReceipt(command, next.Graph, current)
	other := crossNodeCert(t, f.db, ctx)
	hold, e := f.db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Rollback()
	if _, e = hold.ExecContext(ctx, `SELECT 1 FROM project_quotas WHERE project_id=$1 FOR UPDATE`, execProject); e != nil {
		t.Fatal(e)
	}
	complete := func(c context.Context, x *x509.Certificate) error {
		return f.s.CompleteRebootCollection(c, x, command.OperationID, receipt)
	}
	requireRefusedBeforeLock(t, ctx, "the project quota row lock", f.cert, other, map[string]func(context.Context, *x509.Certificate) error{
		"collection/complete": complete,
	})
	if e = hold.Rollback(); e != nil {
		t.Fatal(e)
	}
	if e = complete(ctx, f.cert); e != nil {
		t.Fatal("own node after the lock was released:", e)
	}
}
