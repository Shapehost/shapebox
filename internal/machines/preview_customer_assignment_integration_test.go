//go:build integration

package machines

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
)

func TestCustomerPreviewAssignment(t *testing.T) {
	db, ctx := machinesDatabase(t)
	s := NewStore(db)
	project := strings.Repeat("a", 32)
	user := strings.Repeat("1", 32)
	if _, err := db.ExecContext(ctx, `INSERT INTO projects(id,name) VALUES($1,'A')`, project); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO auth_users(id,email,password_hash) VALUES($1,'owner@example.test','unused')`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'owner')`, project, user); err != nil {
		t.Fatal(err)
	}
	owner := terminalTestPrincipal(t, db, ctx, user)
	request := audit.WithRequest(ctx, audit.Request{UserID: user, AuthnMethod: audit.AuthnSession, AuthSessionID: owner.SessionID})
	reserve := func(a customerPreviewAssignment, expected int64) (customerReservation, error) {
		return s.reserveCustomerPreview(request, owner, [32]byte{1}, "https://example.com", "https://shared.example.net", project, "https://apps.example.co.uk:8443", expected, a)
	}

	// Independent operator input, not derived from the requested origin.
	var now time.Time
	if err := db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	trusted := customerPreviewAssignment{
		Revision: [32]byte{9}, Installation: [32]byte{1}, Dashboard: "https://example.com", Shared: "https://shared.example.net",
		Project: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", Origin: "https://apps.example.co.uk:8443",
		Registration: "example.co.uk", Generation: 1, Expires: now.Add(time.Hour),
	}
	const action = "preview.customer.reserve"
	counts := func(want int) {
		t.Helper()
		var sites, bindings, events int
		err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM preview_customer_sites),
 (SELECT count(*) FROM preview_customer_reservations),
 (SELECT count(*) FROM audit_events WHERE action=$1)`, action).Scan(&sites, &bindings, &events)
		if err != nil || sites != want || bindings != want || events != want {
			t.Fatalf("sites=%d bindings=%d audits=%d want %d each: %v", sites, bindings, events, want, err)
		}
	}
	for name, change := range map[string]func(*customerPreviewAssignment){
		"missing":             func(a *customerPreviewAssignment) { *a = customerPreviewAssignment{} },
		"installation":        func(a *customerPreviewAssignment) { a.Installation = [32]byte{2} },
		"dashboard":           func(a *customerPreviewAssignment) { a.Dashboard = "https://other.example.com" },
		"shared":              func(a *customerPreviewAssignment) { a.Shared = "https://other.example.net" },
		"missing_shared":      func(a *customerPreviewAssignment) { a.Shared = "" },
		"project":             func(a *customerPreviewAssignment) { a.Project = strings.Repeat("b", 32) },
		"sibling":             func(a *customerPreviewAssignment) { a.Origin = "https://other.example.co.uk:8443" },
		"port":                func(a *customerPreviewAssignment) { a.Origin = "https://apps.example.co.uk:9443" },
		"registration":        func(a *customerPreviewAssignment) { a.Registration = "apps.example.co.uk" },
		"previous_generation": func(a *customerPreviewAssignment) { a.Generation = 0 },
		"future_generation":   func(a *customerPreviewAssignment) { a.Generation = 2 },
		"missing_revision":    func(a *customerPreviewAssignment) { a.Revision = [32]byte{} },
		"missing_expiry":      func(a *customerPreviewAssignment) { a.Expires = time.Time{} },
		"expired":             func(a *customerPreviewAssignment) { a.Expires = now.Add(-time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			a := trusted
			change(&a)
			if got, err := reserve(a, 0); !errors.Is(err, ErrUnauthorized) || got != (customerReservation{}) {
				t.Fatalf("reservation=%+v err=%v", got, err)
			}
		})
	}
	counts(0)

	// Keep the session live. Only the assignment expires between the initial
	// authority check and the attempted commit.
	lock, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	if _, err = lock.ExecContext(ctx, "LOCK TABLE preview_customer_sites IN SHARE MODE"); err != nil {
		t.Fatal(err)
	}
	short := trusted
	if err = lock.QueryRowContext(ctx, "SELECT clock_timestamp()+interval '2 seconds'").Scan(&short.Expires); err != nil {
		t.Fatal(err)
	}
	type result struct {
		reservation customerReservation
		err         error
	}
	done := make(chan result, 1)
	go func() {
		got, err := reserve(short, 0)
		done <- result{got, err}
	}()
	for {
		var blocked bool
		err = lock.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM pg_locks
 WHERE relation='preview_customer_sites'::regclass AND mode='RowExclusiveLock'
 AND NOT granted AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))`).Scan(&blocked)
		if err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("no site insert contention")
		case early := <-done:
			t.Fatalf("reservation returned before contention: %+v", early)
		case <-time.After(5 * time.Millisecond):
		}
	}
	var remaining float64
	if err = lock.QueryRowContext(ctx, "SELECT extract(epoch FROM $1::timestamptz-clock_timestamp())", short.Expires).Scan(&remaining); err != nil || remaining <= 0 {
		t.Fatal("assignment expired before contention", err)
	}
	if _, err = lock.ExecContext(ctx, "SELECT pg_sleep($1)", remaining+0.01); err != nil {
		t.Fatal(err)
	}
	if err = lock.Rollback(); err != nil {
		t.Fatal(err)
	}
	if got := <-done; !errors.Is(got.err, ErrUnauthorized) || got.reservation != (customerReservation{}) {
		t.Fatalf("assignment expired under site lock: %+v", got)
	}
	counts(0)

	got, err := reserve(trusted, 0)
	if err != nil || got.Generation != 1 || !commandID.MatchString(got.BindingID) {
		t.Fatalf("valid reservation=%+v err=%v", got, err)
	}
	if next, err := reserve(trusted, 1); !errors.Is(err, ErrUnauthorized) || next != (customerReservation{}) {
		t.Fatalf("assignment reused for another generation: %+v, %v", next, err)
	}
	counts(1)
	wantAudit(t, ctx, db, action, user, project, got.BindingID, "")
}
