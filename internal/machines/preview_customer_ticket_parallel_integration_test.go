//go:build integration

package machines

import (
	"context"
	"errors"
	"sync"
	"testing"
)

func TestCustomerTicketConcurrent(t *testing.T) {
	s, db, ctx, cert, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	authority, a, b, receipt, _ := verifiedStreamBinding(t, s, db, ctx)
	proof := customerRouteProof{a, b, receipt}
	route, replay, err := s.createCustomerPreview(ctx, p, execProject, start.MachineID, "concurrent", 8080, authority, a, b, receipt)
	if err != nil || replay {
		t.Fatal("create customer route", err)
	}
	d, _, err := s.customerPreviewDiscovery(ctx, p, execProject, start.MachineID, route.ID, authority, proof)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.completeCustomerPreviewDiscovery(ctx, cert, previewResult(d), authority, proof); err != nil {
		t.Fatal(err)
	}
	ticket, err := s.issueCustomerPreviewTicket(ctx, p, execProject, start.MachineID, route.ID, authority, proof)
	if err != nil {
		t.Fatal(err)
	}

	// Both calls must have passed preflight and received a valid signature
	// before either can start its final transaction.
	signed := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	var sessions [2]PreviewSession
	var errs [2]error
	var calls sync.WaitGroup
	for i := range signed {
		calls.Go(func() {
			attempt := authority
			attempt.Fetch = func(check context.Context, nonce [32]byte) (customerApproval, []byte, error) {
				decision, sig, err := authority.Fetch(check, nonce)
				if err != nil {
					return customerApproval{}, nil, err
				}
				close(signed[i])
				select {
				case <-signed[1-i]:
					return decision, sig, nil
				case <-check.Done():
					return customerApproval{}, nil, check.Err()
				}
			}
			sessions[i], errs[i] = s.consumeCustomerPreviewTicket(ctx, ticket.Token, route.ExpectedHost, attempt, proof)
		})
	}
	calls.Wait()
	winner := 0
	if errs[0] != nil {
		winner = 1
	}
	loser := 1 - winner
	got := sessions[winner]
	if errs[winner] != nil || got.RouteID != route.ID || got.ExpectedHost != route.ExpectedHost || got.UserID != p.User.ID {
		t.Fatal("expected one customer browser session", errs)
	}
	if sessions[loser] != (PreviewSession{}) || !(errors.Is(errs[loser], ErrUnauthorized) || errors.Is(errs[loser], ErrConflict)) {
		t.Fatal("second redemption did not fail closed", errs[loser])
	}

	ticketHash, err := previewTokenHash(ticket.Token, "bootstrap")
	if err != nil {
		t.Fatal(err)
	}
	sessionHash, err := previewTokenHash(got.Token, "session")
	if err != nil {
		t.Fatal(err)
	}
	var total, linked int
	err = db.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER (
 WHERE s.id=$2 AND s.token_hash=$3 AND s.id=t.session_id AND t.consumed_at IS NOT NULL)
 FROM preview_browser_sessions s LEFT JOIN preview_tickets t ON t.preview_id=s.preview_id AND t.token_hash=$4
 WHERE s.preview_id=$1`, route.ID, got.ID, sessionHash, ticketHash).Scan(&total, &linked)
	if err != nil || total != 1 || linked != 1 {
		t.Fatal("expected only the winning session linked to the consumed ticket", total, linked, err)
	}
}
