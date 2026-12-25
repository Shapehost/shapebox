//go:build integration

package machines

import (
	"context"
	"errors"
	"testing"

	"github.com/shapehost/shapebox/internal/auth"
)

func TestCustomerRouteIssueRecheck(t *testing.T) {
	s, db, ctx, _, start, template := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	outsider := terminalTestPrincipal(t, db, ctx, "foreign")
	other, _, err := s.Create(ctx, "operator", "project", "another-project", template.ID)
	if err != nil {
		t.Fatal(err)
	}
	authority, a, b, receipt, withdraw := verifiedStreamBinding(t, s, db, ctx)

	// A second connection must not hide a transaction held across Fetch.
	// The withdrawal needs the same connection and exclusive project lock.
	db.SetMaxOpenConns(1)
	refuse := func(key string, actor auth.Principal, machine string, pin [32]byte, floor int64, wantFetch bool, wantErr error) {
		t.Helper()
		attempt := authority
		attempt.MinimumInvalidThrough = floor
		calls := 0
		attempt.Fetch = func(check context.Context, nonce [32]byte) (customerApproval, []byte, error) {
			calls++
			if !wantFetch || calls != 1 || db.Stats().InUse != 0 {
				t.Fatalf("%s: unexpected Fetch (calls=%d, connections in use=%d)", key, calls, db.Stats().InUse)
			}
			decision, sig, err := authority.Fetch(check, nonce)
			if err != nil || len(sig) == 0 {
				t.Fatal("operator approval", err)
			}
			switch key {
			case "signature":
				sig[0] ^= 1
			case "withdraw":
				// Return a genuine signed approval after withdrawal has
				// committed. The issuer must recheck the SQL proof.
				withdraw()
				if check.Err() != nil {
					t.Fatal("withdrawal exceeded the approval deadline", check.Err())
				}
			}
			return decision, sig, nil
		}
		got, replay, err := s.createCustomerPreview(ctx, actor, execProject, machine, key, 8080, attempt, a, b, pin)
		if !errors.Is(err, wantErr) || replay || got != (PreviewRoute{}) || (calls == 1) != wantFetch {
			t.Fatalf("%s: expected refusal, got route=%q replay=%v fetches=%d err=%v", key, got.ID, replay, calls, err)
		}
		var routes int
		if err := db.QueryRowContext(ctx, "SELECT count(*) FROM preview_routes").Scan(&routes); err != nil || routes != 0 {
			t.Fatal(key, "unexpected preview routes", routes, err)
		}
	}
	refuse("project", outsider, start.MachineID, receipt, 0, false, ErrUnauthorized)
	refuse("machine", p, other.ID, receipt, 0, false, ErrUnauthorized)
	changed := receipt
	changed[0] ^= 1
	refuse("receipt", p, start.MachineID, changed, 0, false, ErrConflict)
	refuse("negative-floor", p, start.MachineID, receipt, -1, false, ErrConflict)
	refuse("invalidated", p, start.MachineID, receipt, b.Generation, false, ErrConflict)
	refuse("signature", p, start.MachineID, receipt, 0, true, ErrConflict)
	refuse("withdraw", p, start.MachineID, receipt, 0, true, ErrConflict)
}

func TestCustomerManagementRecheck(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	p := terminalTestPrincipal(t, db, ctx, "operator")
	authority, a, b, receipt, _ := verifiedStreamBinding(t, s, db, ctx)
	route, replay, err := s.createCustomerPreview(ctx, p, execProject, start.MachineID, "read-recheck", 8080, authority, a, b, receipt)
	if err != nil || replay {
		t.Fatal("create customer route", err)
	}
	customer := CustomerPreview{store: s, authority: authority, proof: customerRouteProof{a, b, receipt}}
	other := customer
	id, err := randomPreviewID()
	if err != nil || id == b.BindingID {
		t.Fatal("generate distinct binding", err)
	}
	other.proof.reservation.BindingID = id
	// A denied read must not disclose the request to the operator.
	refuseRead := func(c CustomerPreview, principal auth.Principal, want error) {
		t.Helper()
		c.authority.Fetch = func(context.Context, [32]byte) (customerApproval, []byte, error) {
			t.Fatal("denied management read reached the operator")
			return customerApproval{}, nil, nil
		}
		if got, err := c.GetPreview(ctx, principal, execProject, start.MachineID, route.ID); !errors.Is(err, want) || got != (PreviewRoute{}) {
			t.Fatal("expected empty management result", want, err)
		}
	}
	refuseRead(customer, terminalTestPrincipal(t, db, ctx, "foreign"), ErrUnauthorized)
	refuseRead(customer, terminalTestPrincipal(t, db, ctx, "operator"), ErrUnauthorized)
	refuseRead(other, p, ErrConflict)
	if got, err := other.RevokePreview(ctx, p, execProject, start.MachineID, route.ID); !errors.Is(err, ErrConflict) || got != (PreviewRoute{}) {
		t.Fatal("revocation through a different binding", err)
	}
	if got, err := customer.GetPreview(ctx, p, execProject, start.MachineID, route.ID); err != nil || got != route {
		t.Fatal("wrong binding changed the original route", err)
	}

	// Revoke on the only connection after signing but before returning the
	// valid approval. The first read must have released its transaction.
	db.SetMaxOpenConns(1)
	calls := 0
	customer.authority.Fetch = func(check context.Context, nonce [32]byte) (customerApproval, []byte, error) {
		calls++
		if calls != 1 || db.Stats().InUse != 0 {
			t.Fatal("unexpected approval call or held connection", calls, db.Stats().InUse)
		}
		decision, sig, err := authority.Fetch(check, nonce)
		if err != nil || len(sig) == 0 {
			t.Fatal("operator approval", err)
		}
		if revoked, err := customer.RevokePreview(check, p, execProject, start.MachineID, route.ID); err != nil || revoked.RevokedAt == nil {
			t.Fatal("owner revocation during approval", err)
		}
		return decision, sig, nil
	}
	if got, err := customer.GetPreview(ctx, p, execProject, start.MachineID, route.ID); calls != 1 || !errors.Is(err, ErrConflict) || got != (PreviewRoute{}) {
		t.Fatal("expected empty result after revocation during approval", calls, err)
	}
}

func TestCustomerRouteSessionRevokedDuringApproval(t *testing.T) {
	s, db, ctx, _, start, _ := execStoreFixture(t)
	authority, a, b, receipt, _ := verifiedStreamBinding(t, s, db, ctx)
	db.SetMaxOpenConns(1)
	for _, operation := range []string{"issue", "replay", "read"} {
		t.Run(operation, func(t *testing.T) {
			p := terminalTestPrincipal(t, db, ctx, "operator")
			key := "session-" + operation
			issue := func(operator customerAuthority) (PreviewRoute, bool, error) {
				return s.createCustomerPreview(ctx, p, execProject, start.MachineID, key, 8080, operator, a, b, receipt)
			}
			var id string
			if operation != "issue" {
				route, replay, err := issue(authority)
				if err != nil || replay {
					t.Fatal("create customer route", err)
				}
				id = route.ID
			}
			snapshot := func() string {
				t.Helper()
				var rows string
				if err := db.QueryRowContext(ctx, `SELECT COALESCE(jsonb_agg(r ORDER BY r.id), '[]')::text
 FROM preview_routes r WHERE project_id=$1`, execProject).Scan(&rows); err != nil {
					t.Fatal(err)
				}
				return rows
			}
			before := snapshot()
			attempt := authority
			calls := 0
			attempt.Fetch = func(check context.Context, nonce [32]byte) (customerApproval, []byte, error) {
				calls++
				decision, sig, err := authority.Fetch(check, nonce)
				if err != nil || len(sig) == 0 {
					t.Fatal("operator approval", err)
				}
				// Leave the proof and route intact. Only the caller loses access.
				var revoked string
				if err := db.QueryRowContext(check, `UPDATE auth_sessions SET revoked_at=clock_timestamp()
 WHERE id=$1 AND revoked_at IS NULL RETURNING id`, p.SessionID).Scan(&revoked); err != nil {
					t.Fatal("revoke caller during approval", err)
				}
				return decision, sig, nil
			}
			var got PreviewRoute
			var replay bool
			var err error
			if operation == "read" {
				customer := CustomerPreview{store: s, authority: attempt, proof: customerRouteProof{a, b, receipt}}
				got, err = customer.GetPreview(ctx, p, execProject, start.MachineID, id)
			} else {
				got, replay, err = issue(attempt)
			}
			if calls != 1 || !errors.Is(err, ErrUnauthorized) || replay || got != (PreviewRoute{}) {
				t.Fatal("expected empty result after session revocation", calls, replay, err)
			}
			if snapshot() != before {
				t.Fatal("session revocation during approval changed routes")
			}
		})
	}
}
