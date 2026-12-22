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

// The fixture pins the customer generation in memory. It exercises a shared
// session independently of the durable customer route admission path.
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
			session := sec60Session(t, s, ctx, cert, start, p, key, host)
			attached, err := s.AttachPreview(ctx, session.Token, host)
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
				got, err := s.CheckPreviewAttachment(check, session.Token, host, id.AttachmentID)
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
			previeworigin.CustomerAttachmentFixture(t, execProject, a.Origin, start.MachineID, key, b.Generation, expires, current, authorized, revoke, customer)
			if proof, attachment := current(ctx, execProject, a.Origin, b.Generation), authorized(ctx); proof == customer || attachment != customer {
				t.Fatalf("after %s withdrawal proof=%t attachment=%t", reason, proof, attachment)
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
