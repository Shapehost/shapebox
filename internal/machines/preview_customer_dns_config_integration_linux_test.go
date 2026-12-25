//go:build integration && linux

package machines

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/previeworigin"
)

func TestCustomerDNSReviewHandoff(t *testing.T) {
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
	path, _, cfg := dnsConfigFixture(t)
	a := customerPreviewFixtureAssignment(installation, dashboard, shared, project, origin, 0)
	a.Expires = a.Expires.UTC()
	b, err := s.reserveCustomerPreview(request(owner), owner, installation, dashboard, shared, project, origin, 0, a)
	if err != nil {
		t.Fatal(err)
	}
	scope := previeworigin.CustomerScope{Installation: installation, Project: project, Binding: b.BindingID, Generation: uint64(b.Generation), Origin: origin}
	cfg.Assignment, cfg.BindingID, cfg.InvalidThrough = a, b.BindingID, 0
	pin := writeCustomerOperatorJSON(t, path, cfg)
	issue := func(p auth.Principal, digest [32]byte, floor int64) (customerProofChallenge, error) {
		return s.issueCustomerDNSFile(request(p), p, scope, dashboard, shared, path, digest, floor, 300)
	}
	wrongPin := pin
	wrongPin[0] ^= 1
	if c, err := issue(admin, wrongPin, 0); !errors.Is(err, ErrConflict) || c != (customerProofChallenge{}) {
		t.Fatal("wrong review pin", err)
	}
	if c, err := issue(admin, pin, b.Generation); !errors.Is(err, ErrConflict) || c != (customerProofChallenge{}) {
		t.Fatal("withdrawn generation", err)
	}
	if c, err := issue(owner, pin, 0); !errors.Is(err, ErrUnauthorized) || c != (customerProofChallenge{}) {
		t.Fatal("project owner issued without platform authority", err)
	}
	// Replace the review with identical bytes after authorization, while
	// the challenge insert is waiting. The original file lock still holds.
	func() {
		wait, cancel := context.WithTimeout(request(admin), 5*time.Second)
		defer cancel()
		gate, err := db.BeginTx(wait, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer gate.Rollback()
		if _, err := gate.ExecContext(wait, "LOCK TABLE preview_customer_challenges IN SHARE MODE"); err != nil {
			t.Fatal(err)
		}
		var pid int
		if err := gate.QueryRowContext(wait, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
			t.Fatal(err)
		}
		type result struct {
			challenge customerProofChallenge
			err       error
		}
		done := make(chan result, 1)
		go func() {
			c, err := s.issueCustomerDNSFile(wait, admin, scope, dashboard, shared, path, pin, 0, 300)
			done <- result{c, err}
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
				t.Fatal("issue insert did not wait", early.err)
			case <-time.After(5 * time.Millisecond):
			}
		}
		if writeCustomerOperatorJSON(t, path+".new", cfg) != pin {
			t.Fatal("replacement bytes differ")
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
		if err := gate.Rollback(); err != nil {
			t.Fatal(err)
		}
		var got result
		select {
		case got = <-done:
		case <-wait.Done():
			t.Fatal(wait.Err())
		}
		if !errors.Is(got.err, ErrConflict) || got.challenge != (customerProofChallenge{}) {
			t.Fatal("replaced review allowed issuance", got.err)
		}
	}()
	exec(`ALTER TABLE audit_events ADD CONSTRAINT refuse_issue CHECK (action <> 'preview.customer.issue') NOT VALID`)
	c, err := issue(admin, pin, 0)
	exec("ALTER TABLE audit_events DROP CONSTRAINT refuse_issue")
	var pg *pgconn.PgError
	if !errors.As(err, &pg) || pg.Code != "23514" || pg.ConstraintName != "refuse_issue" || c != (customerProofChallenge{}) {
		t.Fatal("audit refusal did not withhold challenge", err)
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM preview_customer_challenges WHERE binding_id=$1", b.BindingID).Scan(&count); err != nil ||
		count != 0 || len(auditEvents(t, ctx, db, "preview.customer.issue", b.BindingID)) != 0 {
		t.Fatal("refusal left a challenge or audit event", count, err)
	}
	challenge, err := issue(admin, pin, 0)
	if err != nil || challenge.Name != "_shapebox-preview.apps.example.org" || challenge.ExpiresAt-challenge.IssuedAt != 300 {
		t.Fatal("fresh review failed to issue challenge", err)
	}
	if c, err := issue(admin, pin, 0); !errors.Is(err, ErrConflict) || c != (customerProofChallenge{}) {
		t.Fatal("challenge replay", err)
	}
	wantAudit(t, ctx, db, "preview.customer.issue", adminID, project, b.BindingID, "")
	// A stale floor must fail before any DNS request.
	if review, closeReview, err := loadCustomerDNSReview(ctx, scope, dashboard, shared, path, pin, b.Generation); err != ErrConflict || closeReview != nil || review.set != nil {
		t.Fatal("withdrawn generation", err)
	}
	for _, replace := range []bool{true, false} {
		review, release, err := loadCustomerDNSReview(ctx, scope, dashboard, shared, path, pin, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		calls := 0
		out, err := s.observeReviewedCustomerProof(request(admin), admin, dashboard, shared, review, func(_ context.Context, base string, servers []netip.Addr) (string, error) {
			calls++
			if base != origin || !slices.Equal(servers, cfg.Servers) {
				t.Fatal("reviewed inputs changed")
			}
			if replace {
				if writeCustomerOperatorJSON(t, path+".new", cfg) != pin {
					t.Fatal("replacement bytes differ")
				}
				if err := os.Rename(path+".new", path); err != nil {
					t.Fatal(err)
				}
			}
			return challenge.Value, nil
		})
		if calls != 1 {
			t.Fatal("lookup count", calls, err)
		}
		if replace {
			if err == nil || out != (customerProofRecord{}) || len(auditEvents(t, ctx, db, "preview.customer.verify", b.BindingID)) != 0 {
				t.Fatal("replaced review committed", err)
			}
			var count int
			if err := db.QueryRowContext(ctx, "SELECT count(*) FROM preview_customer_proofs WHERE binding_id=$1", b.BindingID).Scan(&count); err != nil || count != 0 {
				t.Fatal("unexpected proof", count, err)
			}
			continue
		}
		if err != nil || out.expires != challenge.ExpiresAt {
			t.Fatal("verification failed", err)
		}
		proof, err := decodeCustomerPreviewRecord(scope, dashboard, shared, []byte(out.raw), out.pin)
		if err != nil || proof.assignment != a || proof.reservation != b || proof.receipt != out.receipt {
			t.Fatal("record mismatch", err)
		}
		wantAudit(t, ctx, db, "preview.customer.verify", adminID, project, b.BindingID, "")
	}
}
