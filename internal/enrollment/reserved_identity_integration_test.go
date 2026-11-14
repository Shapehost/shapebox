//go:build integration

package enrollment

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestReservedNodeIdentityIssueRedeemReplay(t *testing.T) {
	s, db, ctx := fixture(t)
	ticket, e := s.Issue(ctx, "admin", "lab", "reserved", time.Minute)
	if e != nil || len(ticket.ReservedNodeID) != 32 {
		t.Fatal("issue reservation failed", e)
	}
	old, e := s.Issue(ctx, "admin", "lab", "reserved", time.Minute)
	if e != nil || old.ReservedNodeID != ticket.ReservedNodeID || old.Token != "" {
		t.Fatal("issue replay", e)
	}
	var n int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM nodes`).Scan(&n); e != nil || n != 0 {
		t.Fatal("reservation created node", e)
	}
	request := csr(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, e := s.Redeem(ctx, ticket.Token, request)
			if e != nil || id.NodeID != ticket.ReservedNodeID {
				t.Errorf("redeem reserved identity: %v", e)
			}
		}()
	}
	wg.Wait()
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM nodes`).Scan(&n); e != nil || n != 1 {
		t.Fatal("multiple identities", n, e)
	}
	if _, e = s.Redeem(ctx, ticket.Token, csr(t)); !errors.Is(e, ErrConflict) {
		t.Fatal("different CSR", e)
	}
	if e = s.Revoke(ctx, "admin", ticket.ReservedNodeID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Redeem(ctx, ticket.Token, request); !errors.Is(e, ErrUnavailable) {
		t.Fatal("revoked replay", e)
	}
}
func TestReservedNodeIdentityLegacyAndExpired(t *testing.T) {
	s, db, ctx := fixture(t)
	ticket, e := s.Issue(ctx, "admin", "lab", "legacy", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE enrollment_tickets SET reserved_node_id=NULL WHERE id=$1`, ticket.ID); e != nil {
		t.Fatal(e)
	}
	replay, e := s.Issue(ctx, "admin", "lab", "legacy", time.Minute)
	if e != nil || replay.ReservedNodeID != "" || replay.Token != "" {
		t.Fatal("legacy issue replay", e)
	}
	request := csr(t)
	id, e := s.Redeem(ctx, ticket.Token, request)
	if e != nil || len(id.NodeID) != 32 {
		t.Fatal("legacy redeem", e)
	}
	again, e := s.Redeem(ctx, ticket.Token, request)
	if e != nil || again.NodeID != id.NodeID {
		t.Fatal("legacy replay", e)
	}
	expired, e := s.Issue(ctx, "admin", "lab", "expired-reserved", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE enrollment_tickets SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, expired.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Redeem(ctx, expired.Token, csr(t)); !errors.Is(e, ErrUnavailable) {
		t.Fatal("expired reservation", e)
	}
	var n int
	if e = db.QueryRowContext(ctx, `SELECT count(*) FROM nodes WHERE id=$1`, expired.ReservedNodeID).Scan(&n); e != nil || n != 0 {
		t.Fatal("expired reservation created node", e)
	}
}

func TestReservedNodeIdentityConcurrentIssueAndCollision(t *testing.T) {
	s, db, ctx := fixture(t)
	results := make(chan Ticket, 4)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, e := s.Issue(ctx, "admin", "lab", "concurrent-reservation", time.Minute)
			if e != nil {
				t.Error(e)
				return
			}
			results <- v
		}()
	}
	wg.Wait()
	close(results)
	var id string
	secrets := 0
	for v := range results {
		if id == "" {
			id = v.ReservedNodeID
		}
		if v.ReservedNodeID != id {
			t.Fatal("different reservations")
		}
		if v.Token != "" {
			secrets++
		}
	}
	if len(id) != 32 || secrets != 1 {
		t.Fatal("reservation issuance", secrets)
	}
	legacy, e := s.Issue(ctx, "admin", "lab", "collision-legacy", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE enrollment_tickets SET reserved_node_id=NULL WHERE id=$1`, legacy.ID); e != nil {
		t.Fatal(e)
	}
	existing, e := s.Redeem(ctx, legacy.Token, csr(t))
	if e != nil {
		t.Fatal(e)
	}
	collision, e := s.Issue(ctx, "admin", "lab", "collision", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.ExecContext(ctx, `UPDATE enrollment_tickets SET reserved_node_id=$2 WHERE id=$1`, collision.ID, existing.NodeID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Redeem(ctx, collision.Token, csr(t)); e == nil {
		t.Fatal("identity collision silently replaced")
	}
	var pending bool
	if e = db.QueryRowContext(ctx, `SELECT consumed_at IS NULL AND node_id IS NULL AND reserved_node_id=$2 FROM enrollment_tickets WHERE id=$1`, collision.ID, existing.NodeID).Scan(&pending); e != nil || !pending {
		t.Fatal("collision partially consumed", e)
	}
}
