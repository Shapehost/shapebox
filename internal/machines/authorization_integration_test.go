//go:build integration

package machines

import (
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
