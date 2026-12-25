//go:build integration

package enrollment

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestCancelTicketRefusesRedemptionAndIsIdempotent(t *testing.T) {
	s, db, ctx := fixture(t)
	ticket, err := s.Issue(ctx, "admin", "pool", "cancel-key", time.Minute)
	if err != nil || ticket.Token == "" || ticket.ReservedNodeID == "" {
		t.Fatal(err)
	}
	for _, c := range []struct {
		actor, id, reason string
		want              error
	}{
		{"viewer", ticket.ID, CancelWithdrawn, ErrUnauthorized},
		{"admin", ticket.ID, "because", ErrInvalid},
		{"admin", ticket.ID, "", ErrInvalid},
		{"admin", "not-a-ticket", CancelWithdrawn, ErrInvalid},
		{"admin", "0123456789abcdef0123456789abcdef", CancelWithdrawn, ErrUnavailable},
	} {
		if _, err = s.CancelTicket(ctx, c.actor, c.id, c.reason); !errors.Is(err, c.want) {
			t.Fatalf("CancelTicket(%s,%s,%q) = %v, want %v", c.actor, c.id, c.reason, err, c.want)
		}
	}
	var audits int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM enrollment_ticket_cancellations`).Scan(&audits); err != nil || audits != 0 {
		t.Fatal("refused cancellation wrote an audit record", audits, err)
	}

	first, err := s.CancelTicket(ctx, "admin", ticket.ID, CancelIssuanceReplyLost)
	if err != nil {
		t.Fatal(err)
	}
	if first.Replayed || first.TicketID != ticket.ID || first.Pool != "pool" || first.ReservedNodeID != ticket.ReservedNodeID || first.CancelledBy != "admin" || first.Reason != CancelIssuanceReplyLost || first.CancelledAt.IsZero() {
		t.Fatalf("unexpected cancellation %+v", first)
	}
	replay, err := s.CancelTicket(ctx, "admin", ticket.ID, CancelIssuanceReplyLost)
	if err != nil || !replay.Replayed || !replay.CancelledAt.Equal(first.CancelledAt) || replay.CancelledBy != "admin" {
		t.Fatalf("idempotent replay %+v %v", replay, err)
	}
	if _, err = s.CancelTicket(ctx, "admin", ticket.ID, CancelCompromised); !errors.Is(err, ErrConflict) {
		t.Fatal("different reason replaced the audit record", err)
	}

	if _, err = s.Redeem(ctx, ticket.Token, csr(t)); !errors.Is(err, ErrUnavailable) {
		t.Fatal("cancelled ticket redeemed", err)
	}
	var nodes, consumed int
	if err = db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM nodes WHERE id=$1),(SELECT count(*) FROM enrollment_tickets WHERE id=$2 AND consumed_at IS NOT NULL)`, ticket.ReservedNodeID, ticket.ID).Scan(&nodes, &consumed); err != nil || nodes != 0 || consumed != 0 {
		t.Fatal("cancelled ticket issued an identity", nodes, consumed, err)
	}
	var reason, actor string
	if err = db.QueryRowContext(ctx, `SELECT reason,actor_user_id,count(*) OVER () FROM enrollment_ticket_cancellations WHERE ticket_id=$1`, ticket.ID).Scan(&reason, &actor, &audits); err != nil || reason != CancelIssuanceReplyLost || actor != "admin" || audits != 1 {
		t.Fatal("audit record", reason, actor, audits, err)
	}
	// Issuance replay still reports the ticket identity without a token.
	again, err := s.Issue(ctx, "admin", "pool", "cancel-key", time.Minute)
	if err != nil || again.ID != ticket.ID || again.Token != "" {
		t.Fatal("issuance replay after cancellation", err)
	}

	redeemed, err := s.Issue(ctx, "admin", "pool", "redeemed-key", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Redeem(ctx, redeemed.Token, csr(t)); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CancelTicket(ctx, "admin", redeemed.ID, CancelWithdrawn); !errors.Is(err, ErrConflict) {
		t.Fatal("redeemed ticket cancelled", err)
	}
	// The database keeps cancellation and consumption exclusive even without the store.
	if _, err = db.ExecContext(ctx, `UPDATE enrollment_tickets SET cancelled_at=clock_timestamp() WHERE id=$1`, redeemed.ID); err == nil {
		t.Fatal("database admitted cancellation of a consumed ticket")
	}

	// An expired, unredeemed ticket can still be cancelled for the record.
	expired, err := s.Issue(ctx, "admin", "pool", "expired-key", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, `UPDATE enrollment_tickets SET expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, expired.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CancelTicket(ctx, "admin", expired.ID, CancelWithdrawn); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id='admin'"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CancelTicket(ctx, "admin", ticket.ID, CancelIssuanceReplyLost); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("disabled administrator replayed cancellation", err)
	}
}

func TestCancelTicketRacesRedemptionExactlyOnce(t *testing.T) {
	s, _, ctx := fixture(t)
	for i := 0; i < 8; i++ {
		ticket, err := s.Issue(ctx, "admin", "pool", fmt.Sprintf("race-%d", i), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		request := csr(t)
		var wg sync.WaitGroup
		var cancelErr, redeemErr error
		wg.Add(2)
		go func() { defer wg.Done(); _, cancelErr = s.CancelTicket(ctx, "admin", ticket.ID, CancelWithdrawn) }()
		go func() { defer wg.Done(); _, redeemErr = s.Redeem(ctx, ticket.Token, request) }()
		wg.Wait()
		switch {
		case cancelErr == nil && errors.Is(redeemErr, ErrUnavailable):
		case redeemErr == nil && errors.Is(cancelErr, ErrConflict):
		default:
			t.Fatalf("race %d: cancel=%v redeem=%v", i, cancelErr, redeemErr)
		}
	}
}

func TestListPageBytewiseNodeIDs(t *testing.T) {
	s, db, ctx := fixture(t)
	// The CLI and dashboard compare ASCII IDs bytewise. A locale-aware
	// comparison can interleave lower and upper case across pages.
	if _, err := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,state,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
 SELECT id,'pool','Validating',id,sha256(convert_to(id,'UTF8')),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour'
 FROM (VALUES ('a1'),('B1'),('1'),('b1'),('A2'),('a2'),('A1')) AS fixture(id)`); err != nil {
		t.Fatal(err)
	}
	want := []string{"1", "A1", "A2", "B1", "a1", "a2", "b1"}
	after := ""
	for len(want) > 0 {
		page, next, err := s.ListPage(ctx, "admin", after, 2)
		n := min(2, len(want))
		if err != nil || len(page) != n {
			t.Fatalf("after %q got %d nodes, want %d, err=%v", after, len(page), n, err)
		}
		for i, node := range page {
			if node.ID != want[i] {
				t.Fatalf("after %q row %d got %q, want %q", after, i, node.ID, want[i])
			}
		}
		wantNext := ""
		if len(want) > n {
			wantNext = want[n-1]
		}
		if next != wantNext {
			t.Fatalf("after %q got cursor %q, want %q", after, next, wantNext)
		}
		after, want = next, want[n:]
	}
}

func TestListPagesBeyondLegacyLimit(t *testing.T) {
	s, db, ctx := fixture(t)
	const total = 2503
	if _, err := db.ExecContext(ctx, `INSERT INTO nodes(id,pool,state,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
SELECT lpad(to_hex(g),32,'0'),'pool','Validating',g::text,sha256(convert_to(g::text,'UTF8')),clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour' FROM generate_series(1,$1::int) g`, total); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(ctx, "admin"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("legacy listing above the bound must stay unavailable", err)
	}
	var ids []string
	after, pages := "", 0
	for {
		page, next, err := s.ListPage(ctx, "admin", after, MaxNodePage)
		if err != nil {
			t.Fatal(err)
		}
		pages++
		for _, n := range page {
			if len(ids) > 0 && n.ID <= ids[len(ids)-1] {
				t.Fatalf("page order or overlap at %s", n.ID)
			}
			ids = append(ids, n.ID)
		}
		if next == "" {
			break
		}
		if next != page[len(page)-1].ID || len(page) != MaxNodePage {
			t.Fatalf("cursor %q does not follow a full page", next)
		}
		after = next
	}
	if len(ids) != total || pages != 3 || ids[0] != fmt.Sprintf("%032x", 1) || ids[total-1] != fmt.Sprintf("%032x", total) {
		t.Fatalf("paged %d nodes in %d pages", len(ids), pages)
	}
	// A page that exactly drains the inventory reports no next cursor.
	page, next, err := s.ListPage(ctx, "admin", ids[total-MaxNodePage-1], MaxNodePage)
	if err != nil || len(page) != MaxNodePage || next != "" {
		t.Fatal("exact final page", len(page), next, err)
	}
	page, next, err = s.ListPage(ctx, "admin", ids[total-1], 5)
	if err != nil || len(page) != 0 || page == nil || next != "" {
		t.Fatal("empty final page", page, next, err)
	}
	small, next, err := s.ListPage(ctx, "admin", "", 7)
	if err != nil || len(small) != 7 || next != ids[6] {
		t.Fatal("small page", len(small), next, err)
	}
	for _, c := range []struct {
		actor, after string
		limit        int
		want         error
	}{
		{"admin", "", 0, ErrInvalid},
		{"admin", "", MaxNodePage + 1, ErrInvalid},
		{"admin", "bad cursor", 10, ErrInvalid},
		{"admin", "-x", 10, ErrInvalid},
		{"viewer", "", 10, ErrUnauthorized},
	} {
		if _, _, err = s.ListPage(ctx, c.actor, c.after, c.limit); !errors.Is(err, c.want) {
			t.Fatalf("ListPage(%s,%q,%d) = %v, want %v", c.actor, c.after, c.limit, err, c.want)
		}
	}
	// At the bound the legacy listing still returns everything.
	if _, err = db.ExecContext(ctx, `DELETE FROM nodes WHERE id>$1`, ids[MaxNodePage-1]); err != nil {
		t.Fatal(err)
	}
	all, err := s.List(ctx, "admin")
	if err != nil || len(all) != MaxNodePage {
		t.Fatal("legacy listing at the bound", len(all), err)
	}
}
