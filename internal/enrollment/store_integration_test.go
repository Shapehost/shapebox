//go:build integration

package enrollment

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/pem"
	"errors"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"os"
	"sync"
	"testing"
	"time"
)

func fixture(t *testing.T) (*Store, *sql.DB, context.Context) {
	t.Helper()
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("disposable PostgreSQL required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid database configuration")
	}
	adminDB := stdlib.OpenDB(*cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	id, err := randomID()
	if err != nil {
		t.Fatal(err)
	}
	schema := "enrollment_test_" + id
	if _, err = adminDB.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	// The pool gets its own copy of the configuration (stdlib.OpenDB copies it
	// shallowly, so it would otherwise share RuntimeParams with the admin pool),
	// tagged with application_name=schema: lock-wait observers must see only
	// this fixture's backends, not those of another test process sharing the
	// database.
	cfg = cfg.Copy()
	cfg.RuntimeParams["search_path"] = schema
	cfg.RuntimeParams["application_name"] = schema
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(8)
	t.Cleanup(func() {
		db.Close()
		clean, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, e := adminDB.ExecContext(clean, "DROP SCHEMA "+schema+" CASCADE"); e != nil {
			t.Error(e)
		}
		adminDB.Close()
		cancel()
	})
	requireAdminUntagged(t, ctx, adminDB, schema)
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true),('viewer','viewer@example.test','unused',false)"); err != nil {
		t.Fatal(err)
	}
	ca, key, err := nodepki.CreateCA(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := nodepki.NewIssuer(ca, key)
	if err != nil {
		t.Fatal(err)
	}
	return NewStore(db, issuer), db, ctx
}
func csr(t *testing.T) []byte {
	t.Helper()
	_, request, err := nodepki.GenerateAgentCSR()
	if err != nil {
		t.Fatal(err)
	}
	return request
}
func leaf(t *testing.T, id Identity) *x509.Certificate {
	t.Helper()
	b, _ := pem.Decode(id.CertificatePEM)
	if b == nil {
		t.Fatal("missing certificate")
	}
	c, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func TestIssueReplayAndAdminScope(t *testing.T) {
	s, db, ctx := fixture(t)
	ticket, err := s.Issue(ctx, "admin", "pool", "key", time.Minute)
	if err != nil || ticket.Token == "" {
		t.Fatal(err)
	}
	replay, err := s.Issue(ctx, "admin", "pool", "key", time.Minute)
	if err != nil || replay.ID != ticket.ID || replay.Token != "" || !replay.ExpiresAt.Equal(ticket.ExpiresAt) {
		t.Fatal("issue replay leaked/replaced token", err)
	}
	if _, err = s.Issue(ctx, "admin", "other", "key", time.Minute); !errors.Is(err, ErrConflict) {
		t.Fatal(err)
	}
	if _, err = s.Issue(ctx, "viewer", "pool", "key", time.Minute); !errors.Is(err, ErrUnauthorized) {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id='admin'"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.List(ctx, "admin"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("disabled admin listed nodes")
	}
}
func TestConcurrentRedemptionExactReplayAndFencing(t *testing.T) {
	s, db, ctx := fixture(t)
	ticket, err := s.Issue(ctx, "admin", "pool", "concurrent", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request := csr(t)
	type answer struct {
		id  Identity
		err error
	}
	answers := make(chan answer, 4)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); id, e := s.Redeem(ctx, ticket.Token, request); answers <- answer{id, e} }()
	}
	wg.Wait()
	close(answers)
	var identity Identity
	for a := range answers {
		if a.err != nil {
			t.Fatal(a.err)
		}
		if identity.NodeID == "" {
			identity = a.id
		}
		if a.id.NodeID != identity.NodeID || !bytes.Equal(a.id.CertificatePEM, identity.CertificatePEM) {
			t.Fatal("CSR replay changed identity")
		}
	}
	var count int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM nodes").Scan(&count); err != nil || count != 1 {
		t.Fatal("duplicate node", err)
	}
	if _, err = s.Redeem(ctx, ticket.Token, csr(t)); !errors.Is(err, ErrConflict) {
		t.Fatal("different CSR replay accepted", err)
	}
	cert := leaf(t, identity)
	n, err := s.Heartbeat(ctx, cert, 1, []byte(`{"kvm":true}`))
	if err != nil || n.State != "Validating" || n.Sequence != 1 {
		t.Fatal("heartbeat promoted/failed", err)
	}
	if _, err = s.Heartbeat(ctx, cert, 1, []byte(`{}`)); !errors.Is(err, ErrStaleSequence) {
		t.Fatal("stale sequence accepted")
	}
	if err = s.Revoke(ctx, "viewer", n.ID); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("viewer revoked node")
	}
	if err = s.Revoke(ctx, "admin", n.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Heartbeat(ctx, cert, 2, []byte(`{}`)); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked heartbeat accepted")
	}
	var revoked *RevokedError
	if !errors.As(err, &revoked) || revoked.NodeID != n.ID {
		t.Fatal("revoked heartbeat not typed", err)
	}
	if _, err = s.Redeem(ctx, ticket.Token, request); !errors.Is(err, ErrUnavailable) {
		t.Fatal("revoked identity replayed")
	}
}
func TestRedeemExpiresAfterLockWait(t *testing.T) {
	s, db, ctx := fixture(t)
	ticket, err := s.Issue(ctx, "admin", "pool", "expiry", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE enrollment_tickets SET expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1", ticket.ID); err != nil {
		t.Fatal(err)
	}
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	var id string
	if err = holder.QueryRowContext(ctx, "SELECT id FROM enrollment_tickets WHERE id=$1 FOR UPDATE", ticket.ID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	var holderPID int
	if err = holder.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&holderPID); err != nil {
		t.Fatal(err)
	}
	request := csr(t)
	done := make(chan error, 1)
	go func() { _, e := s.Redeem(ctx, ticket.Token, request); done <- e }()
	deadline := time.Now().Add(time.Second)
	for {
		var waiting bool
		// Only this fixture's backends, blocked by the holder: another test
		// process's redemption waiting on its own ticket must not count.
		if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND application_name=current_setting('application_name') AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%enrollment_tickets%' AND query NOT LIKE '%pg_stat_activity%')`, holderPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no lock wait")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for {
		var expired bool
		if err = holder.QueryRowContext(ctx, "SELECT expires_at<=clock_timestamp() FROM enrollment_tickets WHERE id=$1", id).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		if expired {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err = holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatal("expired redemption accepted", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var count int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM nodes").Scan(&count); err != nil || count != 0 {
		t.Fatal("expiry persisted node", err)
	}
}
func TestRedeemRollbackAndExpiredCertificate(t *testing.T) {
	s, db, ctx := fixture(t)
	ticket, err := s.Issue(ctx, "admin", "pool", "rollback", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	request := csr(t)
	if _, err = db.ExecContext(ctx, "ALTER TABLE enrollment_tickets ADD CONSTRAINT fail_consume CHECK(consumed_at IS NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Redeem(ctx, ticket.Token, request); err == nil {
		t.Fatal("expected atomic failure")
	}
	var count int
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM nodes").Scan(&count); err != nil || count != 0 {
		t.Fatal("partial node persisted", err)
	}
	if _, err = db.ExecContext(ctx, "ALTER TABLE enrollment_tickets DROP CONSTRAINT fail_consume"); err != nil {
		t.Fatal(err)
	}
	identity, err := s.Redeem(ctx, ticket.Token, request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE node_certificates SET not_before=clock_timestamp()-interval '2 hours',not_after=clock_timestamp()-interval '1 hour'"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Heartbeat(ctx, leaf(t, identity), 1, []byte(`{}`)); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("expired identity accepted")
	}
	if _, err = s.Redeem(ctx, ticket.Token, request); !errors.Is(err, ErrUnavailable) {
		t.Fatal("expired replay accepted")
	}
}

// requireAdminUntagged fails when a connection the admin pool dials now
// carries the fixture pool's search_path or application_name. stdlib.OpenDB
// keeps the ConnConfig's RuntimeParams map and dials lazily, so a fixture
// configuration that is not its own Copy leaks into later admin connections.
// The admin pool has dialed at most one connection so far, so the second
// checkout is dialed here, after the fixture's parameters were set.
func requireAdminUntagged(t *testing.T, ctx context.Context, admin *sql.DB, schema string) {
	t.Helper()
	held, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	fresh, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	var application, searchPath string
	if err = fresh.QueryRowContext(ctx, `SELECT current_setting('application_name'), current_setting('search_path')`).Scan(&application, &searchPath); err != nil {
		t.Fatal(err)
	}
	if application == schema || searchPath == schema {
		t.Fatalf("admin pool carries the fixture pool's parameters: application_name=%q search_path=%q", application, searchPath)
	}
}
