//go:build integration

package machines

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// neverEnrolledCert is a self-signed certificate no node enrolled.
func neverEnrolledCert(t *testing.T) *x509.Certificate {
	t.Helper()
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour)}
	der, e := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	c, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	return c
}

// requireRefusedBeforeLock calls each route with another node's valid
// certificate and a never-enrolled one while a third connection holds a lock
// the route's own node must wait for: both foreign certificates are refused
// ErrUnauthorized at once. The record's own node waits (the control), so the
// lock is really held and the refusals did not race it.
func requireRefusedBeforeLock(t *testing.T, ctx context.Context, lock string, own, other *x509.Certificate, routes map[string]func(context.Context, *x509.Certificate) error) {
	t.Helper()
	stranger := neverEnrolledCert(t)
	for name, call := range routes {
		for _, v := range []struct {
			name string
			cert *x509.Certificate
		}{{"another node's valid certificate", other}, {"never-enrolled certificate", stranger}} {
			c, cancel := context.WithTimeout(ctx, 5*time.Second)
			started := time.Now()
			e := call(c, v.cert)
			cancel()
			if !errors.Is(e, ErrUnauthorized) || time.Since(started) > 2*time.Second {
				t.Fatalf("%s with %s while %s is held: %v after %s, want ErrUnauthorized without waiting", name, v.name, lock, e, time.Since(started))
			}
		}
		c, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		e := call(c, own)
		cancel()
		if e == nil || errors.Is(e, ErrUnauthorized) {
			t.Fatalf("%s: the record's own node did not wait for the held %s: %v", name, lock, e)
		}
	}
}

// TestPublicationCollectionRefusesForeignCertificateBeforeLocks pins the
// lock order of lockCollection (#667 review): its unlocked lookup filters by
// the collector node, so another node naming the victim's tombstoned
// publication is refused before it takes the project's publication locks.
// Without that filter the post-lock collector re-check still refuses it with
// the same answer (the equivalent matrix mutant), but only after the foreign
// request has waited for and held the victim project's locks.
func TestPublicationCollectionRefusesForeignCertificateBeforeLocks(t *testing.T) {
	s, db, ctx, cert, _, p, _ := publicationRestoreFixture(t)
	if _, _, e := s.TombstonePublication(ctx, "operator", "project", p.ID, "delete-lock-order", time.Hour); e != nil {
		t.Fatal(e)
	}
	var tombstone string
	if e := db.QueryRowContext(ctx, `SELECT operation_id FROM snapshot_publication_tombstones WHERE publication_id=$1 AND collector_node_id='node-a' AND revoked_at IS NULL`, p.ID).Scan(&tombstone); e != nil {
		t.Fatal(e)
	}
	other := crossNodeCert(t, db, ctx)
	hold, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Rollback()
	if e = lockPublicationProject(ctx, hold, "project"); e != nil {
		t.Fatal(e)
	}
	plan := strings.Repeat("a", 64)
	requireRefusedBeforeLock(t, ctx, "the project's publication locks", cert, other, map[string]func(context.Context, *x509.Certificate) error{
		"collection-page": func(c context.Context, x *x509.Certificate) error {
			_, e := s.PublicationCollectionPage(c, x, PublicationCollectionPageRequest{PublicationID: p.ID, TombstoneOperationID: tombstone, PlanSHA256: plan, Attempt: 1, Index: 1})
			return e
		},
		"collection-progress": func(c context.Context, x *x509.Certificate) error {
			_, _, e := s.ReportPublicationCollectionProgress(c, x, PublicationCollectionProgressReport{PublicationID: p.ID, TombstoneOperationID: tombstone, PlanSHA256: plan, Attempt: 1})
			return e
		},
		"collection-complete": func(c context.Context, x *x509.Certificate) error {
			_, _, e := s.CompletePublicationCollection(c, x, PublicationCollectionResult{PublicationID: p.ID, TombstoneOperationID: tombstone, PlanSHA256: plan})
			return e
		},
	})
}

// rebootRetirementAdmitted registers, confirms and admits the reboot
// retirement of the fixture machine.
func rebootRetirementAdmitted(t *testing.T) (*Store, *sql.DB, context.Context, *x509.Certificate, RebootRegistration, hostruntime.RebootRetirementCommand) {
	t.Helper()
	s, db, ctx, cert, start, input := rebootCPFixture(t)
	if e := s.RegisterRebootRoot(ctx, "admin", input); e != nil {
		t.Fatal("register", e)
	}
	r := input.Registration
	if e := s.ConfirmRebootRoot(ctx, cert, r.RegistrationID, r.SHA256(), rebootObservation(r.CurrentGeneration)); e != nil {
		t.Fatal("confirm", e)
	}
	command, e := s.AdmitRebootRetirement(ctx, "operator", execProject, start.MachineID, r.RegistrationID, "retire", true)
	if e != nil {
		t.Fatal("admit", e)
	}
	return s, db, ctx, cert, input, command
}

// TestConfirmRebootRootAnswersUnknownLikeAnotherNode (SEC-67): an unknown
// registration gets the answer another node's registration gets, and
// another node naming a real registration is refused before the stored
// registration is decoded, so a stored record it cannot use does not change
// its answer.
func TestConfirmRebootRootAnswersUnknownLikeAnotherNode(t *testing.T) {
	s, db, ctx, cert, _, input := rebootCPFixture(t)
	if e := s.RegisterRebootRoot(ctx, "admin", input); e != nil {
		t.Fatal("register", e)
	}
	other := crossNodeCert(t, db, ctx)
	stranger := neverEnrolledCert(t)
	r := input.Registration
	current := rebootObservation(r.CurrentGeneration)
	unknown := strings.Repeat("c", 32)
	for _, v := range []struct {
		name string
		cert *x509.Certificate
		id   string
	}{{"own node, unknown registration", cert, unknown}, {"another node, real registration", other, r.RegistrationID}, {"another node, unknown registration", other, unknown}, {"never-enrolled, real registration", stranger, r.RegistrationID}, {"never-enrolled, unknown registration", stranger, unknown}} {
		if e := s.ConfirmRebootRoot(ctx, v.cert, v.id, r.SHA256(), current); !errors.Is(e, ErrUnauthorized) {
			t.Fatalf("%s: %v, want ErrUnauthorized", v.name, e)
		}
	}
	// A stored registration that no longer decodes into a valid one: its own
	// node gets the conflict, another node still the unknown answer.
	tx, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, `SET LOCAL session_replication_role=replica`); e != nil {
		t.Fatal(e)
	}
	if _, e = tx.ExecContext(ctx, `UPDATE node_recovery_registrations SET registration='{}'::jsonb WHERE id=$1`, r.RegistrationID); e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(); e != nil {
		t.Fatal(e)
	}
	if e := s.ConfirmRebootRoot(ctx, cert, r.RegistrationID, r.SHA256(), current); !errors.Is(e, ErrConflict) {
		t.Fatalf("own node, undecodable registration: %v, want ErrConflict", e)
	}
	if e := s.ConfirmRebootRoot(ctx, other, r.RegistrationID, r.SHA256(), current); !errors.Is(e, ErrUnauthorized) {
		t.Fatalf("another node, undecodable registration: %v, want ErrUnauthorized", e)
	}
}

// TestRebootAuthorizeRefusesForeignCertificateBeforeRowLock (SEC-67): another
// node, or a never-enrolled certificate, naming a real reboot retirement is
// refused before the retirement row lock and the graph decode, which a third
// connection's row lock would otherwise make it wait for.
func TestRebootAuthorizeRefusesForeignCertificateBeforeRowLock(t *testing.T) {
	s, db, ctx, cert, _, command := rebootRetirementAdmitted(t)
	other := crossNodeCert(t, db, ctx)
	if _, e := s.AuthorizeRebootRetirement(ctx, cert, strings.Repeat("c", 32)); !errors.Is(e, ErrUnauthorized) {
		t.Fatalf("own node, unknown retirement: %v, want ErrUnauthorized", e)
	}
	hold, e := db.BeginTx(ctx, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer hold.Rollback()
	if _, e = hold.ExecContext(ctx, `SELECT 1 FROM machine_reboot_retirements WHERE operation_id=$1 FOR UPDATE`, command.OperationID); e != nil {
		t.Fatal(e)
	}
	requireRefusedBeforeLock(t, ctx, "the retirement row lock", cert, other, map[string]func(context.Context, *x509.Certificate) error{
		"recovery/authorize": func(c context.Context, x *x509.Certificate) error {
			_, e := s.AuthorizeRebootRetirement(c, x, command.OperationID)
			return e
		},
		"recovery/prepare-authorize": func(c context.Context, x *x509.Certificate) error {
			_, e := s.AuthorizeRebootPreparation(c, x, command.OperationID)
			return e
		},
	})
}
