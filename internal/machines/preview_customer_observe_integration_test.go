//go:build integration

package machines

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
)

func TestObserveCustomerProof(t *testing.T) {
	db, ctx := machinesDatabase(t)
	s := NewStore(db)
	exec := func(q string, args ...any) {
		t.Helper()
		short, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		if _, err := db.ExecContext(short, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	project := strings.Repeat("a", 32)
	ownerID, adminID := strings.Repeat("1", 32), strings.Repeat("2", 32)
	exec(`INSERT INTO projects(id,name) VALUES($1,'A')`, project)
	exec(`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES
 ($1,'owner@example.test','unused',false),($2,'admin@example.test','unused',true)`, ownerID, adminID)
	exec(`INSERT INTO project_memberships(project_id,user_id,role) VALUES($1,$2,'owner')`, project, ownerID)
	owner := terminalTestPrincipal(t, db, ctx, ownerID)
	admin := terminalTestPrincipal(t, db, ctx, adminID)
	admin.User.PlatformAdmin = true
	const dashboard, shared = "https://example.com", "https://shared.example.net"
	const origin = "https://apps.example.org:8443"
	installation := [32]byte{1}
	request := func(p auth.Principal) context.Context {
		return audit.WithRequest(ctx, audit.Request{UserID: p.User.ID, AuthnMethod: audit.AuthnSession, AuthSessionID: p.SessionID})
	}
	assignments := make(map[customerReservation]customerPreviewAssignment)
	reserve := func(expected int64) customerReservation {
		t.Helper()
		short, cancel := context.WithTimeout(request(owner), 5*time.Second)
		defer cancel()
		a := customerPreviewFixtureAssignment(installation, dashboard, shared, project, origin, expected)
		b, err := s.reserveCustomerPreview(short, owner, installation, dashboard, shared, project, origin, expected, a)
		if err != nil {
			t.Fatal(err)
		}
		assignments[b] = a
		return b
	}
	issue := func(b customerReservation) string {
		t.Helper()
		c, err := s.issueCustomerProof(request(admin), admin, installation, dashboard, shared, project, b, assignments[b], 300)
		if err != nil {
			t.Fatal(err)
		}
		return c.Value
	}

	// A nil test reader means the lookup must never be reached. Always pass a
	// non-nil callback to the store so the preflight refusal is observable.
	observe := func(p auth.Principal, b customerReservation, read func() (string, error)) ([32]byte, error) {
		t.Helper()
		calls := 0
		receipt, err := s.observeCustomerProof(request(p), p, installation, dashboard, shared, project, b, assignments[b], func(c context.Context, base string) (string, error) {
			calls++
			if c.Err() != nil || base != origin {
				t.Fatal("reader received a cancelled context or incorrect origin")
			}
			if read == nil || calls > 1 {
				t.Fatal("unexpected TXT lookup")
			}
			return read()
		})
		if read != nil && calls != 1 {
			t.Fatalf("expected one TXT lookup, got %d: %v", calls, err)
		}
		return receipt, err
	}
	refuse := func(p auth.Principal, b customerReservation, read func() (string, error)) error {
		t.Helper()
		receipt, err := observe(p, b, read)
		if err == nil || receipt != ([32]byte{}) {
			t.Fatal("unexpected observation success or nonempty receipt")
		}
		return err
	}

	first := reserve(0)
	refuse(admin, first, nil) // no challenge
	oldValue := issue(first)
	refuse(owner, first, nil)
	badSession := admin
	badSession.SessionID = owner.SessionID
	refuse(badSession, first, nil)

	// The reader must run outside the project lock. Change only the generation
	// while it runs, leaving the canonical origin identical.
	var current customerReservation
	refuse(admin, first, func() (string, error) {
		current = reserve(first.Generation)
		return oldValue, nil
	})
	refuse(admin, first, nil)
	value := issue(current)

	// Keep the database generation and challenge fixed. A change to the
	// operator's review alone must invalidate an in-flight observation.
	for _, change := range []string{"stale", "replace", "withdraw", "reinstall"} {
		t.Run("review_"+change, func(t *testing.T) {
			server := netip.MustParseAddr("1.1.1.1")
			other := netip.MustParseAddr("8.8.8.8")
			set := customerAuthoritySet{
				installation: installation, project: project, binding: current,
				assignment: assignments[current], origin: origin, servers: []netip.Addr{server},
			}
			var source customerReviewSource
			review := source.publish(set)
			set.servers[0] = other
			if change == "stale" {
				source.publish(set)
			}
			// A failed read must not let the reader edit the addresses
			// seen by a second lookup under the same published review.
			for attempt := 1; attempt <= 2; attempt++ {
				calls := 0
				got, err := s.observeReviewedCustomerProof(request(admin), admin, dashboard, shared, review, func(c context.Context, base string, servers []netip.Addr) (string, error) {
					calls++
					if change == "stale" || calls != 1 || c.Err() != nil || base != origin || len(servers) != 1 || servers[0] != server {
						t.Fatal("unexpected lookup or changed authority set")
					}
					servers[0] = other
					if attempt == 1 {
						return "", errors.New("incomplete lookup")
					}
					switch change {
					case "replace":
						source.publish(set)
					case "withdraw":
						source.withdraw()
					case "reinstall":
						source.withdraw()
						set.servers[0] = server
						source.publish(set)
					}
					return value, nil
				})
				if err == nil || got != (customerProofRecord{}) || (change != "stale" && calls != 1) {
					t.Fatalf("unexpected observation result on attempt %d, calls=%d, error=%v", attempt, calls, err)
				}
			}
			var clean bool
			if err := db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT FROM preview_customer_proofs)
 AND NOT EXISTS(SELECT FROM audit_events WHERE action='preview.customer.verify')`).Scan(&clean); err != nil || !clean {
				t.Fatal("operator review refusal left a proof or audit event", err)
			}
		})
	}

	// SHARE allows both preflight reads, but stalls the proof INSERT.
	// Withdraw after the answer was accepted, before the final audit.
	t.Run("withdraw_at_insert", func(t *testing.T) {
		wait, cancel := context.WithTimeout(request(admin), 5*time.Second)
		defer cancel()
		lock, err := db.BeginTx(wait, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer lock.Rollback()
		if _, err := lock.ExecContext(wait, "LOCK TABLE preview_customer_proofs IN SHARE MODE"); err != nil {
			t.Fatal(err)
		}
		var pid int
		if err := lock.QueryRowContext(wait, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
			t.Fatal(err)
		}
		var source customerReviewSource
		review := source.publish(customerAuthoritySet{
			installation: installation, project: project, binding: current,
			assignment: assignments[current], origin: origin, servers: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
		})
		done := make(chan error, 1)
		go func() {
			got, err := s.observeReviewedCustomerProof(wait, admin, dashboard, shared, review, func(context.Context, string, []netip.Addr) (string, error) {
				return value, nil
			})
			if got != (customerProofRecord{}) {
				err = errors.New("receipt escaped withdrawal")
			}
			done <- err
		}()
		for {
			var blocked bool
			if err := db.QueryRowContext(wait, "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))", pid).Scan(&blocked); err != nil {
				t.Fatal(err)
			}
			if blocked {
				break
			}
			select {
			case early := <-done:
				t.Fatal("proof insert did not wait", early)
			case <-time.After(5 * time.Millisecond):
			}
		}
		source.withdraw()
		if err := lock.Rollback(); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, ErrConflict) {
			t.Fatal("expected changed review refusal", err)
		}
		if len(auditEvents(t, ctx, db, "preview.customer.verify", current.BindingID)) != 0 {
			t.Fatal("withdrawn review left a verification event")
		}
	})

	for name, change := range map[string]func(*customerPreviewAssignment){
		"origin":   func(a *customerPreviewAssignment) { a.Origin = "https://other.example.org:8443" },
		"deadline": func(a *customerPreviewAssignment) { a.Expires = a.Expires.Add(time.Minute) },
		"revision": func(a *customerPreviewAssignment) { a.Revision[31] ^= 0xff },
	} {
		wrong := assignments[current]
		change(&wrong)
		if got, err := s.observeCustomerProof(request(admin), admin, installation, dashboard, shared, project, current, wrong, func(context.Context, string) (string, error) {
			t.Fatalf("replacement assignment %s reached the reader", name)
			return value, nil
		}); err == nil || got != ([32]byte{}) {
			t.Fatalf("replacement assignment %s accepted", name)
		}
	}

	// The stored session expires before the assignment and challenge. Even
	// a complete answer arriving at the session deadline must be refused.
	short := terminalTestPrincipal(t, db, ctx, adminID)
	short.User.PlatformAdmin = true
	exec("UPDATE auth_sessions SET expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1", short.SessionID)
	reachedDeadline := false
	late, lateErr := s.observeCustomerProof(request(short), short, installation, dashboard, shared, project, current, assignments[current], func(lookup context.Context, base string) (string, error) {
		if base != origin || lookup.Err() != nil {
			t.Fatal("unexpected reader origin or expired context at entry")
		}
		select {
		case <-lookup.Done():
			reachedDeadline = errors.Is(lookup.Err(), context.DeadlineExceeded)
		case <-time.After(5 * time.Second):
			t.Fatal("lookup outlived session")
		}
		return value, nil
	})
	if !reachedDeadline || lateErr == nil || late != ([32]byte{}) {
		t.Fatal("session expiry during lookup did not refuse the reply", lateErr)
	}

	refuse(admin, current, func() (string, error) {
		exec(`UPDATE auth_users SET platform_admin=false WHERE id=$1`, adminID)
		return value, nil
	})
	refuse(admin, current, nil)
	exec(`UPDATE auth_users SET platform_admin=true WHERE id=$1`, adminID)

	revoked := terminalTestPrincipal(t, db, ctx, adminID)
	revoked.User.PlatformAdmin = true
	refuse(revoked, current, func() (string, error) {
		exec("UPDATE auth_sessions SET revoked_at=clock_timestamp() WHERE id=$1", revoked.SessionID)
		return value, nil
	})
	refuse(revoked, current, nil)

	// A partial reply accompanied by an error is unusable, and resolver
	// diagnostics must not be forwarded or exposed through error wrapping.
	diagnostic := errors.New("private-resolver-diagnostic")
	err := refuse(admin, current, func() (string, error) { return value, diagnostic })
	if errors.Is(err, diagnostic) || strings.Contains(err.Error(), diagnostic.Error()) || strings.Contains(err.Error(), value) {
		t.Fatal("reader error or TXT reply exposed")
	}
	refuse(admin, current, func() (string, error) { return oldValue, nil })
	var count int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM preview_customer_proofs`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("proofs after refusals: %d, %v", count, err)
	}

	var before int64
	receipt, err := observe(admin, current, func() (string, error) {
		if err := db.QueryRowContext(ctx, `SELECT floor(extract(epoch FROM clock_timestamp()))::bigint`).Scan(&before); err != nil {
			t.Fatal(err)
		}
		return value, nil
	})
	if err != nil || receipt == ([32]byte{}) {
		t.Fatalf("current observation failed: %v", err)
	}
	refuse(admin, current, nil) // spent
	var stored bool
	err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM preview_customer_proofs WHERE binding_id=$1
 AND actor_id=$2 AND receipt_digest=$3 AND observed_at >= $4 AND observed_at <= verified_at
 AND verified_at <= floor(extract(epoch FROM clock_timestamp()))::bigint)`, current.BindingID, adminID, receipt[:], before).Scan(&stored)
	if err != nil || !stored {
		t.Fatalf("missing receipt or invalid observation window: %v", err)
	}
	wantAudit(t, ctx, db, "preview.customer.verify", adminID, project, current.BindingID, "")
	if len(auditEvents(t, ctx, db, "preview.customer.verify", first.BindingID)) != 0 {
		t.Fatal("verified a superseded generation")
	}

	// Stall the pending challenge read after the first clock sample. No
	// authority may be contacted when the lookup window has already closed.
	next := reserve(current.Generation)
	challenge, err := s.issueCustomerProof(request(admin), admin, installation, dashboard, shared, project, next, assignments[next], 3)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Rollback()
	if _, err = lock.ExecContext(ctx, "LOCK TABLE preview_customer_challenges IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err = lock.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	called := make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() {
		_, err := s.observeCustomerProof(request(admin), admin, installation, dashboard, shared, project, next, assignments[next], func(context.Context, string) (string, error) {
			called <- struct{}{}
			return challenge.Value, nil
		})
		done <- err
	}()
	wait, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	for {
		var blocked bool
		if err = db.QueryRowContext(wait, "SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))", pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case early := <-done:
			t.Fatal("challenge read did not block", early)
		case <-time.After(5 * time.Millisecond):
		}
	}
	var remaining float64
	if err = lock.QueryRowContext(wait, "SELECT $1::bigint-extract(epoch FROM clock_timestamp())", challenge.ExpiresAt).Scan(&remaining); err != nil || remaining <= 0 {
		t.Fatal("challenge already expired", err)
	}
	if _, err = lock.ExecContext(wait, "SELECT pg_sleep($1)", remaining+0.01); err != nil {
		t.Fatal(err)
	}
	if err = lock.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if !errors.Is(err, ErrConflict) || len(called) != 0 {
			t.Fatal("expired challenge reached the DNS reader", err)
		}
	case <-wait.Done():
		t.Fatal("observation did not return after release")
	}

	// Once verification owns the review, withdrawal must wait through
	// the audit, including rollback on a rejected event. Reuse the same
	// challenge after rollback to prove that it was not consumed.
	binding := reserve(next.Generation)
	answer := issue(binding)
	for _, outcome := range []string{"rollback", "commit"} {
		t.Run("withdraw_during_audit_"+outcome, func(t *testing.T) {
			wait, cancel := context.WithTimeout(request(admin), 6*time.Second)
			defer cancel()
			if outcome == "rollback" {
				if _, err := db.ExecContext(wait, `ALTER TABLE audit_events ADD CONSTRAINT refuse_verify
 CHECK (action <> 'preview.customer.verify') NOT VALID`); err != nil {
					t.Fatal(err)
				}
				defer func() {
					cleanup, stop := context.WithTimeout(ctx, 5*time.Second)
					defer stop()
					if _, err := db.ExecContext(cleanup, "ALTER TABLE audit_events DROP CONSTRAINT refuse_verify"); err != nil {
						t.Error(err)
					}
				}()
			}
			gate, err := db.BeginTx(wait, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Rollback()
			// On an early test failure cancel the observer before
			// releasing the gate or removing the rejection constraint.
			observation, stop := context.WithCancel(wait)
			defer stop()
			var blocker int
			if err := gate.QueryRowContext(wait, "SELECT pg_backend_pid() FROM audit_chain_head FOR UPDATE").Scan(&blocker); err != nil {
				t.Fatal(err)
			}
			var source customerReviewSource
			review := source.publish(customerAuthoritySet{
				installation: installation, project: project, binding: binding,
				assignment: assignments[binding], origin: origin, servers: []netip.Addr{netip.MustParseAddr("192.0.2.1")},
			})
			type result struct {
				record customerProofRecord
				err    error
			}
			done := make(chan result, 1)
			go func() {
				got, err := s.observeReviewedCustomerProof(observation, admin, dashboard, shared, review, func(context.Context, string, []netip.Addr) (string, error) {
					return answer, nil
				})
				done <- result{got, err}
			}()
			tick := time.NewTicker(5 * time.Millisecond)
			defer tick.Stop()
			for {
				var blocked bool
				if err := db.QueryRowContext(wait, `SELECT EXISTS(SELECT FROM pg_stat_activity
 WHERE application_name=current_setting('application_name') AND $1=ANY(pg_blocking_pids(pid)))`, blocker).Scan(&blocked); err != nil {
					t.Fatal(err)
				}
				if blocked {
					break
				}
				select {
				case early := <-done:
					t.Fatal("verification missed audit lock", early.err)
				case <-wait.Done():
					t.Fatal(wait.Err())
				case <-tick.C:
				}
			}
			if source.mu.TryLock() {
				source.mu.Unlock()
				t.Fatal("audit started without a held review")
			}
			withdrawn := make(chan struct{})
			go func() {
				source.withdraw()
				close(withdrawn)
			}()
			// A queued writer prevents further TryRLock calls. Observe
			// that state before releasing the database lock.
			for review.current() {
				select {
				case <-wait.Done():
					t.Fatal("withdrawal never queued")
				case <-tick.C:
				}
			}
			select {
			case <-withdrawn:
				t.Fatal("withdrawal completed while audit was blocked")
			default:
			}
			if err := gate.Rollback(); err != nil {
				t.Fatal(err)
			}
			var got result
			select {
			case got = <-done:
			case <-wait.Done():
				t.Fatal("verification did not finish")
			}
			select {
			case <-withdrawn:
			case <-wait.Done():
				t.Fatal("verification did not release review")
			}
			if review.current() {
				t.Fatal("withdrawn review still active")
			}
			var proofs, matching int
			if err := db.QueryRowContext(wait, `SELECT count(*), count(*) FILTER (WHERE actor_id=$2 AND receipt_digest=$3)
 FROM preview_customer_proofs WHERE binding_id=$1`, binding.BindingID, adminID, got.record.receipt[:]).Scan(&proofs, &matching); err != nil {
				t.Fatal(err)
			}
			if outcome == "rollback" {
				var pg *pgconn.PgError
				if !errors.As(got.err, &pg) || pg.Code != "23514" || pg.ConstraintName != "refuse_verify" || got.record != (customerProofRecord{}) ||
					proofs != 0 || len(auditEvents(t, wait, db, "preview.customer.verify", binding.BindingID)) != 0 {
					t.Fatal("expected verification audit rejection without proof or event", got.err)
				}
				return
			}
			if got.err != nil || got.record.receipt == ([32]byte{}) || got.record.raw == "" || got.record.pin == ([32]byte{}) || proofs != 1 || matching != 1 {
				t.Fatal("missing committed proof", got.err)
			}
			wantAudit(t, wait, db, "preview.customer.verify", adminID, project, binding.BindingID, "")
		})
	}
}
