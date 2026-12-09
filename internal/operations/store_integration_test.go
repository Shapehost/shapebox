//go:build integration

package operations

import (
	"context"
	"database/sql"
	"errors"
	"github.com/shapehost/shapebox/migrations"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Every test creates and drops only its random schema. The DSN must point to
// an explicitly disposable lab database whose role can create schemas.
func database(t *testing.T) (*sql.DB, context.Context) {
	t.Helper()
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set isolated AGENTS_CLOUD_TEST_DATABASE_URL")
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database configuration")
	}
	admin := stdlib.OpenDB(*config)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	suffix, err := identifier()
	if err != nil {
		t.Fatal(err)
	}
	schema := "operations_test_" + suffix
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
	db.SetMaxOpenConns(16)
	t.Cleanup(func() {
		db.Close()
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, err := admin.ExecContext(cleanup, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("cleanup schema: %v", err)
		}
		admin.Close()
		cancel()
	})
	requireAdminUntagged(t, ctx, admin, schema)
	if err := migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	return db, ctx
}
func request(key string) Request {
	return Request{ProjectID: "project-a", Action: "machine.create", IdempotencyKey: key, DesiredState: []byte(`{"state":"running"}`)}
}
func TestConcurrentIdempotencyAndScope(t *testing.T) {
	db, ctx := database(t)
	store := Store{DB: db}
	type answer struct {
		op      Operation
		created bool
		err     error
	}
	answers := make(chan answer, 12)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			op, created, err := store.Admit(ctx, request("shared"))
			answers <- answer{op, created, err}
		}()
	}
	wg.Wait()
	close(answers)
	var first string
	created := 0
	for a := range answers {
		if a.err != nil {
			t.Fatal(a.err)
		}
		if first == "" {
			first = a.op.ID
		}
		if a.op.ID != first {
			t.Fatal("duplicate operation")
		}
		if a.created {
			created++
		}
		if a.op.Status != "pending" || a.op.ObservedState != nil {
			t.Fatal("desired confused with observed")
		}
	}
	if created != 1 {
		t.Fatalf("created %d operations", created)
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM outbox_events").Scan(&count); err != nil || count != 1 {
		t.Fatalf("event count %d: %v", count, err)
	}
	changed := request("shared")
	changed.DesiredState = []byte(`{"state":"stopped"}`)
	if _, _, err := store.Admit(ctx, changed); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("conflict: %v", err)
	}
	for _, r := range []Request{{ProjectID: "project-b", Action: "machine.create", IdempotencyKey: "shared", DesiredState: changed.DesiredState}, {ProjectID: "project-a", Action: "machine.stop", IdempotencyKey: "shared", DesiredState: changed.DesiredState}} {
		if _, created, err := store.Admit(ctx, r); err != nil || !created {
			t.Fatalf("scope not independent: %v", err)
		}
	}
}
func TestAtomicRollbackOnOutboxFailure(t *testing.T) {
	db, ctx := database(t)
	if _, err := db.ExecContext(ctx, "ALTER TABLE outbox_events ADD CONSTRAINT injected_failure CHECK (event_type <> 'operation.requested')"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (Store{DB: db}).Admit(ctx, request("rollback")); err == nil {
		t.Fatal("expected outbox failure")
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM operations").Scan(&count); err != nil || count != 0 {
		t.Fatalf("partial operation persisted: %d %v", count, err)
	}
}
func TestSkipLockedAndLeaseFencing(t *testing.T) {
	db, ctx := database(t)
	store := Store{DB: db}
	for _, key := range []string{"a", "b", "c"} {
		if _, _, err := store.Admit(ctx, request(key)); err != nil {
			t.Fatal(err)
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var locked string
	if err = tx.QueryRowContext(ctx, "SELECT id FROM outbox_events ORDER BY id LIMIT 1 FOR UPDATE").Scan(&locked); err != nil {
		t.Fatal(err)
	}
	events, err := store.Claim(ctx, "worker-one", 10, time.Minute)
	if err != nil || len(events) != 2 {
		t.Fatalf("SKIP LOCKED: %d %v", len(events), err)
	}
	for _, e := range events {
		if e.ID == locked {
			t.Fatal("claimed locked row")
		}
	}
	if err = tx.Rollback(); err != nil {
		t.Fatal(err)
	}
	extra, err := store.Claim(ctx, "worker-two", 10, time.Minute)
	if err != nil || len(extra) != 1 || extra[0].ID != locked {
		t.Fatalf("leases not exclusive: %+v %v", extra, err)
	}
	old := events[0]
	if err = store.Ack(ctx, old.ID, "wrong-owner", old.Token); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("wrong owner ack: %v", err)
	}
	if _, err = db.ExecContext(ctx, "UPDATE outbox_events SET lease_until=clock_timestamp()-interval '1 second' WHERE id=$1", old.ID); err != nil {
		t.Fatal(err)
	}
	if err = store.Ack(ctx, old.ID, old.Owner, old.Token); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("expired lease ack: %v", err)
	}
	renewed, err := store.Claim(ctx, old.Owner, 1, time.Minute)
	if err != nil || len(renewed) != 1 || renewed[0].ID != old.ID || renewed[0].Token <= old.Token {
		t.Fatalf("lease renewal: %+v %v", renewed, err)
	}
	if err = store.Ack(ctx, old.ID, old.Owner, old.Token); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("stale token ack: %v", err)
	}
	fresh := renewed[0]
	if err = store.Ack(ctx, fresh.ID, fresh.Owner, fresh.Token); err != nil {
		t.Fatal(err)
	}
	if err = store.Ack(ctx, fresh.ID, fresh.Owner, fresh.Token); !errors.Is(err, ErrLeaseLost) {
		t.Fatalf("double ack: %v", err)
	}
	remaining, err := store.Claim(ctx, "worker-four", 100, time.Minute)
	if err != nil || len(remaining) != 0 {
		t.Fatalf("delivered/leased rows reclaimed: %+v %v", remaining, err)
	}
}

func TestAckRejectsLeaseExpiredWhileWaitingOnRowLock(t *testing.T) {
	db, ctx := database(t)
	store := Store{DB: db}
	if _, _, err := store.Admit(ctx, request("blocked-ack")); err != nil {
		t.Fatal(err)
	}
	events, err := store.Claim(ctx, "blocked-worker", 1, 2*time.Second)
	if err != nil || len(events) != 1 {
		t.Fatalf("claim: %+v %v", events, err)
	}
	event := events[0]
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	var locked string
	if err = holder.QueryRowContext(ctx, "SELECT id FROM outbox_events WHERE id=$1 FOR UPDATE", event.ID).Scan(&locked); err != nil {
		t.Fatal(err)
	}
	var holderPID int
	if err = holder.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&holderPID); err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { finished <- store.Ack(ctx, event.ID, event.Owner, event.Token) }()
	// Observe the real server wait, rather than assuming goroutine scheduling:
	// a backend of this fixture blocked by the holder. Another test process's
	// outbox statement waiting on its own lock must not count.
	deadline := time.Now().Add(time.Second)
	for {
		var waiting bool
		if err = db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity
   WHERE datname=current_database() AND application_name=current_setting('application_name') AND pid<>pg_backend_pid()
   AND wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%outbox_events%' AND query NOT LIKE '%pg_stat_activity%')`, holderPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ack did not block on row lock")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Keep the holder unchanged while database realtime passes the lease expiry.
	for {
		var expired bool
		if err = holder.QueryRowContext(ctx, "SELECT lease_until<=clock_timestamp() FROM outbox_events WHERE id=$1", event.ID).Scan(&expired); err != nil {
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
	case err = <-finished:
		if !errors.Is(err, ErrLeaseLost) {
			t.Fatalf("expired blocked ack accepted: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var delivered bool
	if err = db.QueryRowContext(ctx, "SELECT delivered_at IS NOT NULL FROM outbox_events WHERE id=$1", event.ID).Scan(&delivered); err != nil || delivered {
		t.Fatalf("expired event delivered: %v %v", delivered, err)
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
