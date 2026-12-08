//go:build integration

package auth

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/operations"
	"github.com/shapehost/shapebox/migrations"
)

func testDB(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid DB configuration")
	}
	admin := stdlib.OpenDB(*config)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	id, err := identifier()
	if err != nil {
		t.Fatal(err)
	}
	schema := "auth_test_" + id
	if _, err = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	// The pool gets its own copy of the configuration (stdlib.OpenDB copies it
	// shallowly, so it would otherwise share RuntimeParams with the admin pool),
	// tagged with application_name=schema: lock-wait observers must see only
	// this fixture's backends, not those of another test process sharing the
	// database.
	config = config.Copy()
	config.RuntimeParams["search_path"] = schema
	config.RuntimeParams["application_name"] = schema
	db := stdlib.OpenDB(*config)
	db.SetMaxOpenConns(8)
	t.Cleanup(func() {
		db.Close()
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, e := admin.ExecContext(cleanup, "DROP SCHEMA "+schema+" CASCADE"); e != nil {
			t.Error(e)
		}
		admin.Close()
		cancel()
	})
	requireAdminUntagged(t, ctx, admin, schema)
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	return db, ctx
}
func setup(t *testing.T) (*Service, *sql.DB, context.Context, string, LoginResult) {
	t.Helper()
	db, ctx := testDB(t)
	s := NewService(db)
	token := testToken(t)
	if err := s.IssueBootstrap(ctx, token, 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	login, err := s.RedeemBootstrap(ctx, token, "admin@example.com", "correct horse battery staple", "Initial project")
	if err != nil {
		t.Fatal(err)
	}
	return s, db, ctx, token, login
}
func TestBootstrapConcurrencySingleUseAndFileRetry(t *testing.T) {
	db, ctx := testDB(t)
	s := NewService(db)
	token := testToken(t)
	if err := s.IssueBootstrap(ctx, token, 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	var expiry time.Time
	if err := db.QueryRowContext(ctx, "SELECT expires_at FROM auth_bootstrap").Scan(&expiry); err != nil {
		t.Fatal(err)
	}
	if err := s.IssueBootstrap(ctx, token, 30*time.Minute); err != nil {
		t.Fatal(err)
	}
	var after time.Time
	if err := db.QueryRowContext(ctx, "SELECT expires_at FROM auth_bootstrap").Scan(&after); err != nil {
		t.Fatal(err)
	}
	if !after.Equal(expiry) {
		t.Fatal("retry extended expiry")
	}
	other := testToken(t)
	if err := s.IssueBootstrap(ctx, other, 15*time.Minute); !errors.Is(err, ErrBootstrapUnavailable) {
		t.Fatal("bootstrap replaced")
	}
	type result struct {
		login LoginResult
		err   error
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			login, err := s.RedeemBootstrap(ctx, token, "admin@example.com", "correct horse battery staple", "Initial")
			results <- result{login, err}
		}()
	}
	wg.Wait()
	close(results)
	successes := 0
	for r := range results {
		if r.err == nil {
			successes++
			if r.login.SessionToken == "" {
				t.Fatal("no session")
			}
		} else if !errors.Is(r.err, ErrBootstrapUnavailable) {
			t.Fatal(r.err)
		}
	}
	if successes != 1 {
		t.Fatalf("bootstrap successes %d", successes)
	}
	var users, projects, sessions int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM auth_users").Scan(&users); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM projects").Scan(&projects); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM auth_sessions").Scan(&sessions); err != nil {
		t.Fatal(err)
	}
	if users != 1 || projects != 1 || sessions != 1 {
		t.Fatal("bootstrap not atomic/single use")
	}
	if err := s.IssueBootstrap(ctx, token, 15*time.Minute); !errors.Is(err, ErrBootstrapUnavailable) {
		t.Fatal("consumed issuance accepted")
	}
}
func TestSessionRevocationExpiryAndProjectIsolation(t *testing.T) {
	s, db, ctx, bootstrap, login := setup(t)
	if _, err := s.Authenticate(ctx, bootstrap); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("bootstrap authenticates as session")
	}
	principal, err := s.Authenticate(ctx, login.SessionToken)
	if err != nil || principal.User.ID != login.User.ID {
		t.Fatal(err)
	}
	projects, err := s.Projects(ctx, login.SessionToken)
	if err != nil || len(projects) != 1 || projects[0].Role != "owner" {
		t.Fatalf("projects: %+v %v", projects, err)
	}
	store := operations.Store{DB: db}
	own, _, err := store.Admit(ctx, operations.Request{ProjectID: projects[0].ID, Action: "create", IdempotencyKey: "own", DesiredState: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.GetOperation(ctx, login.SessionToken, projects[0].ID, own.ID); err != nil {
		t.Fatal(err)
	}
	foreign, _, err := store.Admit(ctx, operations.Request{ProjectID: "legacy-orphan", Action: "create", IdempotencyKey: "other", DesiredState: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.GetOperation(ctx, login.SessionToken, "legacy-orphan", foreign.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("admin bypassed scope")
	}
	if _, err = db.ExecContext(ctx, "INSERT INTO projects(id,name) VALUES('foreign-project','Foreign')"); err != nil {
		t.Fatal(err)
	}
	foreignReal, _, err := store.Admit(ctx, operations.Request{ProjectID: "foreign-project", Action: "create", IdempotencyKey: "other-real", DesiredState: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.GetOperation(ctx, login.SessionToken, "foreign-project", foreignReal.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("admin bypassed actual foreign project membership")
	}

	if _, err = db.ExecContext(ctx, "DELETE FROM project_memberships WHERE user_id=$1", login.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.GetOperation(ctx, login.SessionToken, projects[0].ID, own.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("removed membership still reads")
	}
	logged, err := s.Login(ctx, "ADMIN@example.com", "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if logged.SessionToken == login.SessionToken {
		t.Fatal("login reused session")
	}
	if err = s.Logout(ctx, logged.SessionToken); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Authenticate(ctx, logged.SessionToken); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked session accepted")
	}
	if _, err = db.ExecContext(ctx, "UPDATE auth_sessions SET expires_at=clock_timestamp()-interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Authenticate(ctx, login.SessionToken); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("expired session accepted")
	}
	if _, err = s.Login(ctx, "admin@example.com", "wrong password"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("wrong password accepted")
	}
}
func TestBootstrapFailureRollsBackAndHashesOnly(t *testing.T) {
	db, ctx := testDB(t)
	s := NewService(db)
	token := testToken(t)
	if err := s.IssueBootstrap(ctx, token, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "ALTER TABLE auth_sessions ADD CONSTRAINT fail_session CHECK(false)"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemBootstrap(ctx, token, "admin@example.com", "correct horse battery staple", "Project"); err == nil {
		t.Fatal("expected rollback")
	}
	var count int
	var consumed bool
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM auth_users").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, "SELECT consumed_at IS NOT NULL FROM auth_bootstrap").Scan(&consumed); err != nil {
		t.Fatal(err)
	}
	if count != 0 || consumed {
		t.Fatal("failed bootstrap partially committed")
	}
	if _, err := db.ExecContext(ctx, "ALTER TABLE auth_sessions DROP CONSTRAINT fail_session"); err != nil {
		t.Fatal(err)
	}
	login, err := s.RedeemBootstrap(ctx, token, "admin@example.com", "correct horse battery staple", "Project")
	if err != nil {
		t.Fatal(err)
	}
	var bh, sh []byte
	var password string
	if err = db.QueryRowContext(ctx, "SELECT token_hash FROM auth_bootstrap").Scan(&bh); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRowContext(ctx, "SELECT token_hash FROM auth_sessions").Scan(&sh); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRowContext(ctx, "SELECT password_hash FROM auth_users").Scan(&password); err != nil {
		t.Fatal(err)
	}
	if len(bh) != 32 || len(sh) != 32 || string(bh) == token || string(sh) == login.SessionToken || password == "correct horse battery staple" {
		t.Fatal("raw credentials persisted")
	}
}
func TestExpiredBootstrapAndDisabledUser(t *testing.T) {
	db, ctx := testDB(t)
	s := NewService(db)
	token := testToken(t)
	if err := s.IssueBootstrap(ctx, token, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE auth_bootstrap SET expires_at=clock_timestamp()-interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemBootstrap(ctx, token, "admin@example.com", "correct horse battery staple", "Project"); !errors.Is(err, ErrBootstrapUnavailable) {
		t.Fatal("expired bootstrap accepted")
	}
	if err := s.IssueBootstrap(ctx, token, time.Minute); !errors.Is(err, ErrBootstrapUnavailable) {
		t.Fatal("expired issuance silently revived")
	}
}
func TestDisabledUserInvalidatesAllSessionsAndLogin(t *testing.T) {
	s, db, ctx, _, login := setup(t)
	if _, err := db.ExecContext(ctx, "UPDATE auth_users SET disabled_at=clock_timestamp() WHERE id=$1", login.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Authenticate(ctx, login.SessionToken); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("disabled user session accepted")
	}
	if _, err := s.Login(ctx, login.User.Email, "correct horse battery staple"); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("disabled user logged in")
	}
}
func TestRenewBootstrapRequiresExpiredUnconsumedSameToken(t *testing.T) {
	db, ctx := testDB(t)
	s := NewService(db)
	token := testToken(t)
	wrong := testToken(t)
	if err := s.RenewBootstrap(ctx, token, time.Minute); !errors.Is(err, ErrBootstrapUnavailable) {
		t.Fatal("renew created missing bootstrap")
	}
	if err := s.IssueBootstrap(ctx, token, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := s.RenewBootstrap(ctx, token, time.Minute); !errors.Is(err, ErrBootstrapUnavailable) {
		t.Fatal("active bootstrap extended")
	}
	if _, err := db.ExecContext(ctx, "UPDATE auth_bootstrap SET expires_at=clock_timestamp()-interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	if err := s.RenewBootstrap(ctx, wrong, time.Minute); !errors.Is(err, ErrBootstrapUnavailable) {
		t.Fatal("mismatched bootstrap renewed")
	}
	if err := s.RenewBootstrap(ctx, token, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedeemBootstrap(ctx, token, "admin@example.com", "correct horse battery staple", "Project"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE auth_bootstrap SET expires_at=clock_timestamp()-interval '1 second'"); err != nil {
		t.Fatal(err)
	}
	if err := s.RenewBootstrap(ctx, token, time.Minute); !errors.Is(err, ErrBootstrapUnavailable) {
		t.Fatal("consumed bootstrap renewed")
	}
}
func TestSessionCapConcurrentAndPruning(t *testing.T) {
	s, db, ctx, _, oldest := setup(t)
	// Concurrent sessions use the same path/row lock as Login without repeating
	// expensive password work: this specifically exercises transactional capping.
	var wg sync.WaitGroup
	failures := make(chan error, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tx, err := db.BeginTx(ctx, nil)
			if err != nil {
				failures <- err
				return
			}
			defer tx.Rollback()
			var id string
			if err = tx.QueryRowContext(ctx, "SELECT id FROM auth_users WHERE id=$1 FOR UPDATE", oldest.User.ID).Scan(&id); err == nil {
				_, err = s.newSession(ctx, tx, oldest.User)
			}
			if err == nil {
				err = tx.Commit()
			}
			failures <- err
		}()
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM auth_sessions WHERE user_id=$1", oldest.User.ID).Scan(&count); err != nil || count != 10 {
		t.Fatalf("cap count=%d err=%v", count, err)
	}
	if _, err := s.Authenticate(ctx, oldest.SessionToken); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("oldest session survived cap")
	}
	newest, err := s.Login(ctx, oldest.User.Email, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Authenticate(ctx, newest.SessionToken); err != nil {
		t.Fatal("newest session lost", err)
	}
	if err = s.Logout(ctx, newest.SessionToken); err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE auth_sessions SET expires_at=clock_timestamp()-interval '1 second' WHERE revoked_at IS NULL"); err != nil {
		t.Fatal(err)
	}
	last, err := s.Login(ctx, oldest.User.Email, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM auth_sessions WHERE user_id=$1", oldest.User.ID).Scan(&count); err != nil || count != 1 {
		t.Fatalf("expired/revoked not pruned: %d %v", count, err)
	}
	if _, err = s.Authenticate(ctx, last.SessionToken); err != nil {
		t.Fatal(err)
	}
}

func testToken(t *testing.T) string {
	t.Helper()
	token, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	return token
}
func TestBootstrapExpiresWhileRedemptionWaitsOnRowLock(t *testing.T) {
	db, ctx := testDB(t)
	s := NewService(db)
	token := testToken(t)
	if err := s.IssueBootstrap(ctx, token, time.Minute); err != nil {
		t.Fatal(err)
	}
	// Shorten fixture expiry without changing normal public issuance bounds.
	if _, err := db.ExecContext(ctx, "UPDATE auth_bootstrap SET expires_at=clock_timestamp()+interval '3 seconds'"); err != nil {
		t.Fatal(err)
	}
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	var locked bool
	if err = holder.QueryRowContext(ctx, "SELECT singleton FROM auth_bootstrap FOR UPDATE").Scan(&locked); err != nil {
		t.Fatal(err)
	}
	var holderPID int
	if err = holder.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&holderPID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.RedeemBootstrap(ctx, token, "admin@example.com", "correct horse battery staple", "Project")
		done <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for {
		var waiting bool
		// Only this fixture's backends, blocked by the holder: another test
		// process's redemption waiting on its own row must not count.
		if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND application_name=current_setting('application_name') AND pid<>pg_backend_pid() AND wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%auth_bootstrap%' AND query NOT LIKE '%pg_stat_activity%')`, holderPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("redemption never blocked on row lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for {
		var expired bool
		if err = holder.QueryRowContext(ctx, "SELECT expires_at<=clock_timestamp() FROM auth_bootstrap").Scan(&expired); err != nil {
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
		if !errors.Is(err, ErrBootstrapUnavailable) {
			t.Fatalf("expired redemption accepted: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var users int
	var consumed bool
	if err = db.QueryRowContext(ctx, "SELECT count(*) FROM auth_users").Scan(&users); err != nil {
		t.Fatal(err)
	}
	if err = db.QueryRowContext(ctx, "SELECT consumed_at IS NOT NULL FROM auth_bootstrap").Scan(&consumed); err != nil {
		t.Fatal(err)
	}
	if users != 0 || consumed {
		t.Fatal("expired blocked redemption mutated bootstrap")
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
