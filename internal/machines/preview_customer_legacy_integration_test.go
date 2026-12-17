//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

func TestCustomerPreviewLegacyAssignment(t *testing.T) {
	db, ctx := machinesDatabase(t)
	s := NewStore(db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	project := strings.Repeat("a", 32)
	ownerID, adminID := strings.Repeat("1", 32), strings.Repeat("2", 32)
	exec(`INSERT INTO projects(id,name) VALUES($1,'A')`, project)
	exec(`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES
 ($1,'owner@example.test','unused',false),($2,'admin@example.test','unused',true)`, ownerID, adminID)
	exec(`INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'owner')`, project, ownerID)
	admin := terminalTestPrincipal(t, db, ctx, adminID)
	admin.User.PlatformAdmin = true
	request := audit.WithRequest(ctx, audit.Request{UserID: adminID, AuthnMethod: audit.AuthnSession, AuthSessionID: admin.SessionID})

	// Reproduce a retained pre-migration claim without calling the new writer.
	const dashboard, shared = "https://example.com", "https://shared.example.net"
	const origin, registration = "https://apps.example.org", "example.org"
	installation := [32]byte{1}
	b := customerReservation{BindingID: strings.Repeat("b", 32), Generation: 1}
	exec(`INSERT INTO preview_customer_sites(registration,project_id,installation)
 VALUES($1,$2,$3)`, registration, project, installation[:])
	exec(`INSERT INTO preview_customer_reservations
 (binding_id,project_id,installation,registration,generation,origin,actor_id,assignment_hash)
 VALUES($1,$2,$3,$4,$5,$6,$7,NULL)`, b.BindingID, project, installation[:], registration, b.Generation, origin, ownerID)
	assignment := customerPreviewFixtureAssignment(installation, dashboard, shared, project, origin, 0)
	if assignment.Revision == ([32]byte{}) || !assignment.matches(installation, dashboard, shared, project, origin, registration, b.Generation) {
		t.Fatal("fixture must supply a matching operator assignment")
	}
	if c, err := s.issueCustomerProof(request, admin, installation, dashboard, shared, project, b, assignment, 300); !errors.Is(err, ErrUnauthorized) || c != (customerProofChallenge{}) {
		t.Fatal("unexpected issuance result for legacy reservation", err)
	}

	// Supply an otherwise valid challenge and direct answer from before the
	// upgrade. Today's matching assignment cannot grant authority retroactively.
	scope := previeworigin.CustomerScope{Installation: installation, Project: project, Binding: b.BindingID, Generation: uint64(b.Generation), Origin: origin}
	var issued int64
	if err := db.QueryRowContext(ctx, `SELECT floor(extract(epoch FROM clock_timestamp()))::bigint`).Scan(&issued); err != nil {
		t.Fatal(err)
	}
	expires := issued + 300
	name, value, hash, err := previeworigin.IssueControlProof(dashboard, scope, issued, expires)
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO preview_customer_challenges(binding_id,actor_id,issued_at,expires_at,challenge_hash)
 VALUES($1,$2,$3,$4,$5)`, b.BindingID, adminID, issued, expires, hash[:])
	answer := previeworigin.TXTObservation{Name: name, Values: []string{value}, Authoritative: true, ObservedAt: issued}
	if _, err = previeworigin.CompareControlProof(dashboard, scope, issued, expires, hash, answer, issued); err != nil {
		t.Fatal(err)
	}
	if got, err := s.verifyCustomerProof(request, admin, installation, dashboard, shared, project, b, assignment, answer); !errors.Is(err, ErrUnauthorized) || got != ([32]byte{}) {
		t.Fatal("unexpected verification result for legacy reservation", err)
	}
	var retained bool
	err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM preview_customer_reservations
 WHERE binding_id=$1 AND assignment_hash IS NULL)
 AND NOT EXISTS(SELECT FROM preview_customer_proofs)
 AND NOT EXISTS(SELECT FROM audit_events WHERE action IN ('preview.customer.issue','preview.customer.verify'))`, b.BindingID).Scan(&retained)
	if err != nil || !retained {
		t.Fatal("legacy claim changed or refusal produced proof or audit state", err)
	}

	// An administrator can retire an old claim without retroactively
	// assigning it. The site stays reserved for the original project.
	if err := s.withdrawCustomerPreview(request, admin, installation, project, b, "delegation_changed"); err != nil {
		t.Fatal("withdraw legacy binding", err)
	}
	owner := terminalTestPrincipal(t, db, ctx, ownerID)
	ownerRequest := audit.WithRequest(ctx, audit.Request{UserID: ownerID, AuthnMethod: audit.AuthnSession, AuthSessionID: owner.SessionID})
	other := strings.Repeat("c", 32)
	exec(`INSERT INTO projects(id,name) VALUES($1,'B')`, other)
	exec(`INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'owner')`, other, ownerID)
	foreign := customerPreviewFixtureAssignment(installation, dashboard, shared, other, origin, 0)
	if got, err := s.reserveCustomerPreview(ownerRequest, owner, installation, dashboard, shared, other, origin, 0, foreign); !errors.Is(err, ErrConflict) || got != (customerReservation{}) {
		t.Fatal("withdrawal released registration to another project", err)
	}
	next := customerPreviewFixtureAssignment(installation, dashboard, shared, project, origin, b.Generation)
	fresh, err := s.reserveCustomerPreview(ownerRequest, owner, installation, dashboard, shared, project, origin, b.Generation, next)
	if err != nil || fresh.Generation != b.Generation+1 || fresh.BindingID == b.BindingID {
		t.Fatal("replacement reservation", err)
	}
	challenge, err := s.issueCustomerProof(request, admin, installation, dashboard, shared, project, fresh, next, 300)
	if err != nil || challenge.Value == "" || challenge.Value == value {
		t.Fatal("expected independent challenge for replacement", err)
	}
	commitment := next.commitment(fresh.BindingID)
	err = db.QueryRowContext(ctx, `SELECT EXISTS (
 SELECT FROM preview_customer_reservations old
 JOIN preview_customer_challenges c ON c.binding_id=old.binding_id
 JOIN preview_customer_withdrawals w ON w.binding_id=old.binding_id
 JOIN preview_customer_reservations cur USING (project_id,installation,registration)
 WHERE old.binding_id=$1 AND old.assignment_hash IS NULL AND c.challenge_hash=$2
 AND w.actor_id=$3 AND w.reason='delegation_changed'
 AND cur.binding_id=$4 AND cur.assignment_hash=$5 AND cur.generation=old.generation+1)
 AND NOT EXISTS (SELECT FROM preview_customer_proofs)
 AND (SELECT count(*) FROM audit_events WHERE action='preview.customer.withdraw' AND outcome='succeeded')=1`,
		b.BindingID, hash[:], adminID, fresh.BindingID, commitment[:]).Scan(&retained)
	if err != nil || !retained {
		t.Fatal("legacy history or replacement commitment mismatch", err)
	}
}
