//go:build integration

package machines

import (
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/guestpreview"
)

func TestCustomerAttachment(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	authority, a, b, receipt, withdraw := verifiedStreamBinding(t, s, db, ctx)
	proof := customerRouteProof{a, b, receipt}
	route, replay, err := s.createCustomerPreview(ctx, p, execProject, start.MachineID, "attachment", 8080, authority, a, b, receipt)
	if err != nil || replay {
		t.Fatal("customer route", err)
	}
	d, _, err := s.customerPreviewDiscovery(ctx, p, execProject, start.MachineID, route.ID, authority, proof)
	if err != nil {
		t.Fatal(err)
	}
	ready, err := s.completeCustomerPreviewDiscovery(ctx, cert, previewResult(d), authority, proof)
	if err != nil || ready.Result == nil {
		t.Fatal("customer discovery", err)
	}
	host := route.ExpectedHost
	ticket, err := s.issueCustomerPreviewTicket(ctx, p, execProject, start.MachineID, route.ID, authority, proof)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.consumeCustomerPreviewTicket(ctx, ticket.Token, host, authority, proof)
	if err != nil {
		t.Fatal(err)
	}
	token := session.Token
	admitted := 0
	admit := func(user, project, node string) (func(), error) {
		admitted++
		if user != p.User.ID || project != execProject || node != start.NodeID {
			t.Error("wrong admission owner")
		}
		return func() {}, nil
	}
	if got, err := s.AttachPreviewAdmitted(ctx, token, host, admit); !errors.Is(err, ErrConflict) || got != (PreviewAttachment{}) || admitted != 0 {
		t.Fatal("shared attachment accepted customer session", err)
	}
	attached, err := s.attachCustomerPreview(ctx, token, host, admit, authority, proof)
	if err != nil || admitted != 1 || attached.UserID != p.User.ID {
		t.Fatal("customer admission", err, admitted)
	}
	id := attached.Identity.AttachmentID
	if attached.Identity != previewIdentity(ready, id) || attached.ExpiresAt.After(session.ExpiresAt) {
		t.Fatal("attachment identity or expiry")
	}
	key := s.signer.PublicKey()
	open := guestpreview.Open{Version: 1, Identity: attached.Identity, ExpiresAt: attached.ExpiresAt}
	if err := executiongrant.VerifyPreviewOpen(key, attached.OpenGrant, open, attached.OpenGrant.Payload.IssuedAt); err != nil {
		t.Fatal("initial open grant", err)
	}
	if got, err := s.CheckPreviewAttachment(ctx, token, host, id); !errors.Is(err, ErrConflict) || got != (PreviewAttachment{}) {
		t.Fatal("shared attachment check", err)
	}
	if got, err := s.RenewPreviewAttachment(ctx, token, host, id); !errors.Is(err, ErrConflict) || got != (PreviewAttachment{}) {
		t.Fatal("shared renewal", err)
	}
	if got, err := s.AuthorizePreviewRequest(ctx, token, host, open.Request()); !errors.Is(err, ErrConflict) || got != (executiongrant.Grant{}) {
		t.Fatal("shared authorization", err)
	}
	check := func(renew bool) (PreviewAttachment, error) {
		return s.customerPreviewAttachment(ctx, token, host, id, renew, authority, proof)
	}
	authorize := func(q guestpreview.Request) (executiongrant.Grant, error) {
		return s.authorizeCustomerPreviewRequest(ctx, token, host, q, authority, proof)
	}
	checked, err := check(false)
	if err != nil || checked.Identity != attached.Identity || !checked.ExpiresAt.Equal(attached.ExpiresAt) {
		t.Fatal("stored attachment", err)
	}
	grant, err := authorize(open.Request())
	if err != nil || executiongrant.VerifyPreviewOpen(key, grant, open, grant.Payload.IssuedAt) != nil {
		t.Fatal("open authorization", err)
	}
	if !t.Run("future_heartbeat", func(t *testing.T) {
		if _, err := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp()+interval '1 hour' WHERE id=$1`, start.NodeID); err != nil {
			t.Fatal(err)
		}
		for _, renew := range []bool{false, true} {
			if got, err := check(renew); !errors.Is(err, ErrNoCapacity) || got != (PreviewAttachment{}) {
				t.Fatal("future heartbeat allowed attachment", renew, err)
			}
		}
		if got, err := authorize(open.Request()); !errors.Is(err, ErrNoCapacity) || got != (executiongrant.Grant{}) {
			t.Fatal("future heartbeat allowed open grant", err)
		}
		if got, err := s.attachCustomerPreview(ctx, token, host, admit, authority, proof); !errors.Is(err, ErrNoCapacity) || got != (PreviewAttachment{}) || admitted != 1 {
			t.Fatal("future heartbeat allowed new admission", admitted, err)
		}
		if _, err := db.ExecContext(ctx, `UPDATE nodes SET last_heartbeat_at=clock_timestamp() WHERE id=$1`, start.NodeID); err != nil {
			t.Fatal(err)
		}
		if got, err := check(false); err != nil || got != checked {
			t.Fatal("refusal changed the original lease", err)
		}
	}) {
		return
	}
	renewed, err := check(true)
	if err != nil || renewed.Identity != attached.Identity || !renewed.ExpiresAt.After(attached.ExpiresAt) || renewed.ExpiresAt.After(session.ExpiresAt) {
		t.Fatal("renewal", err)
	}
	if got, err := authorize(open.Request()); err == nil || got != (executiongrant.Grant{}) {
		t.Fatal("signed old lease")
	}
	renew := guestpreview.Renew{Version: 1, Identity: renewed.Identity, ExpiresAt: renewed.ExpiresAt}
	grant, err = authorize(renew.Request())
	if err != nil || executiongrant.VerifyPreviewRenew(key, grant, renew, grant.Payload.IssuedAt) != nil || executiongrant.VerifyPreviewRenew(key, grant, renew, renew.ExpiresAt) == nil {
		t.Fatal("renewal grant or deadline", err)
	}
	changed := renew.Request()
	changed.Identity.Port++
	if got, err := authorize(changed); err == nil || got != (executiongrant.Grant{}) {
		t.Fatal("signed changed target")
	}
	// A second attachment never leaves the gateway. Only this one can
	// be discarded. The first attachment still needs a retained row.
	customer := CustomerPreview{store: s, authority: authority, proof: proof}
	unsent, err := customer.AttachPreviewAdmitted(ctx, token, host, admit)
	if err != nil || admitted != 2 || unsent.Identity.AttachmentID == id {
		t.Fatal("second attachment", admitted, err)
	}
	withdraw()
	for _, renewLease := range []bool{false, true} {
		if got, err := check(renewLease); err == nil || got != (PreviewAttachment{}) {
			t.Fatal("attachment survived customer withdrawal", renewLease)
		}
	}
	if got, err := authorize(renew.Request()); err == nil || got != (executiongrant.Grant{}) {
		t.Fatal("signed withdrawn renewal")
	}
	customer.authority.Fetch = nil
	for _, field := range []string{"project", "binding"} {
		other := customer
		if field == "project" {
			other.proof.assignment.Project = "another-project"
		} else {
			other.proof.reservation.BindingID = "00000000000000000000000000000001"
		}
		if err := other.ReleasePreviewAttachment(ctx, token, host, id); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("release with different", field, err)
		}
		if err := other.DiscardPreviewAttachment(ctx, token, host, unsent.Identity.AttachmentID); !errors.Is(err, ErrUnauthorized) {
			t.Fatal("discard with different", field, err)
		}
	}
	if retained, live := sec60Rows(t, db, ctx, route.ID); retained != 2 || live != 2 {
		t.Fatal("foreign cleanup changed rows", retained, live)
	}
	if err := customer.DiscardPreviewAttachment(ctx, token, host, unsent.Identity.AttachmentID); err != nil {
		t.Fatal("discard after withdrawal", err)
	}
	if err := customer.ReleasePreviewAttachment(ctx, token, host, id); err != nil {
		t.Fatal("release after withdrawal", err)
	}
	if retained, live := sec60Rows(t, db, ctx, route.ID); retained != 1 || live != 0 {
		t.Fatal("released rows", retained, live)
	}
}
