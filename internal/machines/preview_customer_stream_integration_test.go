//go:build integration

package machines

import (
	"context"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

// Leave time for the post-commit lookup in the 500 ms monitor interval.
const streamCommitBudget = 300 * time.Millisecond

// The TLS and guest endpoints are fixtures. The route, browser session
// and attachment all use the same durable customer reservation.
func TestCustomerPreviewStream(t *testing.T) {
	for _, reason := range []string{"route", "customer"} {
		t.Run(reason, func(t *testing.T) {
			s, db, ctx, cert, start, _ := execStoreFixture(t)
			p := terminalTestPrincipal(t, db, ctx, "operator")
			authority, a, b, receipt, withdraw := verifiedStreamBinding(t, s, db, ctx)
			policy, err := previeworigin.New(a.Dashboard, a.Origin)
			if err != nil {
				t.Fatal(err)
			}
			const key = "stream"
			host, err := policy.RouteHost(execProject, start.MachineID, key)
			if err != nil {
				t.Fatal(err)
			}
			proof := customerRouteProof{a, b, receipt}
			started, err := s.startCustomerPreview(ctx, p, execProject, start.MachineID, key, 8080, func(context.Context, string) (customerAuthority, customerRouteProof, error) {
				return authority, proof, nil
			})
			route := started.Route
			if err != nil || started.Replay || route.ExpectedHost != host {
				t.Fatal("customer route", err)
			}
			d, _, err := s.customerPreviewDiscovery(ctx, p, execProject, start.MachineID, route.ID, authority, proof)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.completeCustomerPreviewDiscovery(ctx, cert, previewResult(d), authority, proof); err != nil {
				t.Fatal(err)
			}
			ticket, err := s.issueCustomerPreviewTicket(ctx, p, execProject, start.MachineID, route.ID, authority, proof)
			if err != nil {
				t.Fatal(err)
			}
			session, err := s.consumeCustomerPreviewTicket(ctx, ticket.Token, host, authority, proof)
			if err != nil || session.RouteID != route.ID {
				t.Fatal("customer session", err)
			}
			attached, err := s.attachCustomerPreview(ctx, session.Token, host, nil, authority, proof)
			if err != nil {
				t.Fatal(err)
			}
			id := attached.Identity
			if session.ExpectedHost != host || id.RouteID != session.RouteID || id.ProjectID != execProject || id.MachineID != start.MachineID || id.Validate() != nil {
				t.Fatal("unexpected preview attachment")
			}
			var proofExpiry int64
			if err := db.QueryRowContext(ctx, "SELECT expires_at FROM preview_customer_proofs WHERE binding_id=$1", b.BindingID).Scan(&proofExpiry); err != nil {
				t.Fatal(err)
			}
			expires := time.Unix(proofExpiry, 0)
			for _, limit := range []time.Time{session.ExpiresAt, attached.ExpiresAt, a.Expires} {
				if limit.Before(expires) {
					expires = limit
				}
			}
			current := func(check context.Context, project, origin string, generation int64) bool {
				return s.customerProofCurrent(check, authority, a, b, receipt, project, origin, generation)
			}
			authorized := func(check context.Context) bool {
				got, err := s.customerPreviewAttachment(check, session.Token, host, id.AttachmentID, false, authority, proof)
				return err == nil && check.Err() == nil && got.Identity == id && got.ExpiresAt.Equal(attached.ExpiresAt) && time.Now().Before(expires)
			}
			if !authorized(ctx) {
				t.Fatal("initial attachment refused")
			}
			revoke := func() {
				short, cancel := context.WithTimeout(ctx, streamCommitBudget)
				defer cancel()
				if _, err := s.RevokePreview(short, p, execProject, start.MachineID, session.RouteID); err != nil {
					t.Fatal(err)
				}
			}
			customer := reason == "customer"
			if customer {
				revoke = withdraw
			}
			// The monitor checks attachment authority first. Either withdrawal
			// denies it, but only customer withdrawal invalidates the proof.
			previeworigin.CustomerAttachmentFixture(t, execProject, a.Origin, start.MachineID, key, b.Generation, expires, current, authorized, revoke, false)
			if valid, attachment := current(ctx, execProject, a.Origin, b.Generation), authorized(ctx); valid == customer || attachment {
				t.Fatalf("after %s withdrawal proof=%t attachment=%t", reason, valid, attachment)
			}
			if err := s.ReleasePreviewAttachment(ctx, session.Token, host, id.AttachmentID); err != nil {
				t.Fatal(err)
			}
			if retained, live := sec60Rows(t, db, ctx, session.RouteID); retained != 1 || live != 0 {
				t.Fatal("attachment rows", retained, live)
			}
		})
	}
}
