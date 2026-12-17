//go:build integration

package machines

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

func customerPreviewFixtureAssignment(installation [32]byte, dashboard, shared, project, origin string, expectedGeneration int64) customerPreviewAssignment {
	registration, _ := previeworigin.CustomerRegistration(dashboard, shared, origin)
	return customerPreviewAssignment{
		Revision: [32]byte{9}, Installation: installation, Dashboard: dashboard, Shared: shared,
		Project: project, Origin: origin, Registration: registration,
		Generation: expectedGeneration + 1, Expires: time.Now().Add(time.Hour),
	}
}

func TestCustomerPreviewReservation(t *testing.T) {
	db, ctx := machinesDatabase(t)
	s := NewStore(db)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	a, b := strings.Repeat("a", 32), strings.Repeat("b", 32)
	exec(`INSERT INTO projects(id,name) VALUES($1,'A'),($2,'B')`, a, b)
	principal := func(project, role, label string) auth.Principal {
		t.Helper()
		id := strings.Repeat(label, 32)
		exec(`INSERT INTO auth_users(id,email,password_hash) VALUES($1,$2,'unused')`, id, id+"@example.test")
		exec(`INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,$3)`, project, id, role)
		return terminalTestPrincipal(t, db, ctx, id)
	}
	owner := principal(a, "owner", "1")
	admin := principal(b, "admin", "2")
	operator := principal(a, "operator", "3")
	disabled := principal(a, "admin", "4")
	revoked := terminalTestPrincipal(t, db, ctx, owner.User.ID)
	exec(`UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id=$1`, disabled.User.ID)
	exec(`UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1`, revoked.SessionID)

	const action = "preview.customer.reserve"
	const dashboard = "https://example.com"
	const shared = "https://shared.example.net"
	installation := [32]byte{1}
	type request struct {
		p               auth.Principal
		project, origin string
	}
	reserve := func(r request, generation int64) (customerReservation, error) {
		c := audit.WithRequest(ctx, audit.Request{UserID: r.p.User.ID, AuthnMethod: audit.AuthnSession, AuthSessionID: r.p.SessionID})
		return s.reserveCustomerPreview(c, r.p, installation, dashboard, shared, r.project, r.origin, generation, customerPreviewFixtureAssignment(installation, dashboard, shared, r.project, r.origin, generation))
	}
	reject := func(r request, generation int64, want error) {
		t.Helper()
		got, err := reserve(r, generation)
		if !errors.Is(err, want) || got != (customerReservation{}) {
			t.Fatalf("%s: got %+v, %v, want %v", r.origin, got, err, want)
		}
	}
	counts := func(want int) {
		t.Helper()
		var sites, bindings, events int
		err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM preview_customer_sites),
 (SELECT count(*) FROM preview_customer_reservations),
 (SELECT count(*) FROM audit_events WHERE action=$1 AND outcome='succeeded')`, action).Scan(&sites, &bindings, &events)
		if err != nil || sites != want || bindings != want || events != want {
			t.Fatalf("sites=%d bindings=%d successful audits=%d want %d each: %v", sites, bindings, events, want, err)
		}
	}
	const first = "https://a.github.io"
	for _, p := range []auth.Principal{operator, disabled, revoked, admin} {
		reject(request{p, a, first}, 0, ErrUnauthorized)
	}
	for _, origin := range []string{"http://apps.example.org", "https://example.org", "https://apps.example.com", "https://apps.example.net:9443"} {
		reject(request{owner, a, origin}, 0, ErrInvalid)
	}
	counts(0)

	// Make the session expire after authorization, while the site insert
	// waits. The final audit window must roll back both pending rows.
	t.Run("expiry_during_site_lock", func(t *testing.T) {
		pending := terminalTestPrincipal(t, db, ctx, owner.User.ID)
		lock, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		if _, err = lock.ExecContext(ctx, "LOCK TABLE preview_customer_sites IN SHARE MODE"); err != nil {
			t.Fatal(err)
		}
		var pid int
		if err = lock.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
			t.Fatal(err)
		}
		exec("UPDATE auth_sessions SET expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1", pending.SessionID)
		type result struct {
			reservation customerReservation
			err         error
		}
		done := make(chan result, 1)
		go func() {
			got, err := reserve(request{pending, a, first}, 0)
			done <- result{got, err}
		}()
		for {
			var blocked bool
			if err = db.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))", pid).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
			if blocked {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("no site lock contention")
			case early := <-done:
				t.Fatal("reservation did not wait", early.err)
			case <-time.After(5 * time.Millisecond):
			}
		}
		var remaining float64
		if err = lock.QueryRowContext(ctx, "SELECT extract(epoch FROM expires_at-clock_timestamp()) FROM auth_sessions WHERE id=$1", pending.SessionID).Scan(&remaining); err != nil || remaining <= 0 {
			t.Fatal("session expired before contention", err)
		}
		if _, err = lock.ExecContext(ctx, "SELECT pg_sleep($1)", remaining+0.01); err != nil {
			t.Fatal(err)
		}
		if err = lock.Rollback(); err != nil {
			t.Fatal(err)
		}
		if got := <-done; !errors.Is(got.err, ErrUnauthorized) || got.reservation != (customerReservation{}) {
			t.Fatal("returned reservation after expiry", got)
		}
	})
	counts(0)

	// Fail after the claim and binding writes. A later request must be able to
	// claim the same registration, with no gaps in the project generation.
	exec(`ALTER TABLE audit_events ADD CONSTRAINT refuse_reservation CHECK (action <> 'preview.customer.reserve') NOT VALID`)
	if got, err := reserve(request{owner, a, first}, 0); err == nil || got != (customerReservation{}) {
		t.Fatalf("failed audit returned %+v, %v", got, err)
	}
	exec(`ALTER TABLE audit_events DROP CONSTRAINT refuse_reservation`)
	counts(0)

	verify := func(r request, got customerReservation, generation int64, registration string) {
		t.Helper()
		if !commandID.MatchString(got.BindingID) || got.Generation != generation {
			t.Fatalf("unexpected binding %+v", got)
		}
		var ok bool
		err := db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM preview_customer_reservations
 WHERE binding_id=$1 AND generation=$2 AND project_id=$3 AND origin=$4 AND registration=$5 AND installation=$6 AND actor_id=$7)`,
			got.BindingID, generation, r.project, r.origin, registration, installation[:], r.p.User.ID).Scan(&ok)
		if err != nil || !ok {
			t.Fatalf("missing binding %s: %v", got.BindingID, err)
		}
		row := wantAudit(t, ctx, db, action, r.p.User.ID, r.project, got.BindingID, "")
		if row.Session != r.p.SessionID || row.Authn != string(audit.AuthnSession) || row.Outcome != "succeeded" || row.Details["generation"] != json.Number(strconv.FormatInt(generation, 10)) {
			t.Fatalf("reservation audit: %+v", row)
		}
	}

	// Hold the site write until both transactions are inside PostgreSQL.
	// The second may be waiting on the first project's advisory lock instead of the site.
	compete := func(x, y request, generation int64) (request, request, customerReservation) {
		t.Helper()
		lock, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		if _, err = lock.ExecContext(ctx, `LOCK TABLE preview_customer_sites IN SHARE MODE`); err != nil {
			t.Fatal(err)
		}
		type result struct {
			r   request
			got customerReservation
			err error
		}
		done := make(chan result, 2)
		for _, r := range []request{x, y} {
			go func() {
				got, err := reserve(r, generation)
				done <- result{r, got, err}
			}()
		}
		deadline := time.After(5 * time.Second)
		for {
			var n int
			if err = db.QueryRowContext(ctx, `SELECT count(*) FROM pg_stat_activity WHERE application_name=current_setting('application_name') AND wait_event_type='Lock'`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n == 2 {
				break
			}
			select {
			case <-deadline:
				t.Fatal("reservations did not overlap")
			case early := <-done:
				t.Fatalf("reservation finished before releasing site lock: %v", early.err)
			case <-time.After(10 * time.Millisecond):
			}
		}
		if err = lock.Rollback(); err != nil {
			t.Fatal(err)
		}
		winner, loser := <-done, <-done
		if winner.err != nil {
			winner, loser = loser, winner
		}
		if winner.err != nil || !errors.Is(loser.err, ErrConflict) || loser.got != (customerReservation{}) {
			t.Fatalf("winner=%v loser=%+v, %v", winner.err, loser.got, loser.err)
		}
		return winner.r, loser.r, winner.got
	}

	// Separate browser sites still share one registration.
	winner, other, initial := compete(request{owner, a, first}, request{admin, b, "https://b.github.io"}, 0)
	verify(winner, initial, 1, "github.io")
	counts(1)
	left := request{winner.p, winner.project, "https://apps.example.org"}
	right := request{winner.p, winner.project, "https://apps.example.co.uk"}
	if got, err := s.reserveCustomerPreview(ctx, winner.p, [32]byte{2}, dashboard, "", winner.project, left.origin, 1, customerPreviewFixtureAssignment([32]byte{2}, dashboard, "", winner.project, left.origin, 1)); !errors.Is(err, ErrConflict) || got != (customerReservation{}) {
		t.Fatalf("changed installation returned %+v, %v", got, err)
	}
	counts(1)
	next, unused, rebound := compete(left, right, 1)
	verify(next, rebound, 2, strings.TrimPrefix(next.origin, "https://apps."))
	reject(other, 0, ErrConflict)  // original registration remains reserved
	reject(unused, 1, ErrConflict) // stale rebind
	verify(winner, initial, 1, "github.io")
	counts(2)

	// Neither losing attempt may have claimed this registration.
	other.origin = unused.origin
	got, err := reserve(other, 0)
	if err != nil {
		t.Fatal(err)
	}
	verify(other, got, 1, strings.TrimPrefix(other.origin, "https://apps."))
	counts(3)

	// Compare all retained names, not just the current generation or port.
	reject(request{winner.p, winner.project, strings.Replace(winner.origin, "https://", "https://child.", 1) + ":8443"}, 2, ErrConflict)
	reject(next, 1<<53-1, ErrInvalid)
	sibling := request{winner.p, winner.project, "https://nested.sibling.github.io:9443"}
	third, err := reserve(sibling, 2)
	if err != nil {
		t.Fatal(err)
	}
	verify(sibling, third, 3, "github.io")
	reject(request{winner.p, winner.project, "https://sibling.github.io"}, 3, ErrConflict)
	var sites int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM preview_customer_sites").Scan(&sites); err != nil || sites != 3 {
		t.Fatal("sibling changed registration count", sites, err)
	}

	// Simulate older suffix rules on both sides of the current boundary.
	exec("INSERT INTO preview_customer_sites(registration,project_id,installation) VALUES('com.au',$1,$2)", other.project, installation[:])
	reject(request{winner.p, winner.project, "https://app.fresh.com.au"}, 3, ErrConflict)
	exec("INSERT INTO preview_customer_sites(registration,project_id,installation) VALUES('nested.example.de',$1,$2)", other.project, installation[:])
	reject(request{winner.p, winner.project, "https://app.example.de"}, 3, ErrConflict)

}
