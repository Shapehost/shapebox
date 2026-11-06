//go:build integration

package migrations

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func testDatabase(t *testing.T) (*sql.DB, context.Context) {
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
	t.Cleanup(func() { admin.Close(); cancel() })
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	schema := "migrations_test_" + hex.EncodeToString(random[:])
	if _, err = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	config.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*config)
	db.SetMaxOpenConns(16)
	t.Cleanup(func() {
		db.Close()
		cleanup, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		if _, err := admin.ExecContext(cleanup, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("schema cleanup: %v", err)
		}
	})
	return db, ctx
}

func TestConcurrentApplyAndReplay(t *testing.T) {
	db, ctx := testDatabase(t)
	var wg sync.WaitGroup
	failures := make(chan error, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); failures <- Apply(ctx, db) }()
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	var count int
	var checksum string
	if err := db.QueryRowContext(ctx, "SELECT count(*), (SELECT sha256 FROM schema_migrations WHERE version=4) FROM schema_migrations").Scan(&count, &checksum); err != nil || count != 4 || checksum != SHA256 {
		t.Fatalf("migration ledger: %d %s %v", count, checksum, err)
	}
	if _, err := db.ExecContext(ctx, "SELECT 1 FROM operations; SELECT 1 FROM outbox_events"); err != nil {
		t.Fatal(err)
	}
}
func TestChecksumDriftAndUnknownFuture(t *testing.T) {
	for _, future := range []bool{false, true} {
		t.Run(fmt.Sprint(future), func(t *testing.T) {
			db, ctx := testDatabase(t)
			if err := Apply(ctx, db); err != nil {
				t.Fatal(err)
			}
			expected := ErrDrift
			if future {
				expected = ErrUnknownVersion
				if _, err := db.ExecContext(ctx, "INSERT INTO schema_migrations(version,name,sha256) VALUES(99,'future',$1)", SHA256); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := db.ExecContext(ctx, "UPDATE schema_migrations SET sha256=repeat('0',64)"); err != nil {
					t.Fatal(err)
				}
			}
			if err := Apply(ctx, db); !errors.Is(err, expected) {
				t.Fatalf("expected %v, got %v", expected, err)
			}
		})
	}
}
func TestAllOrNothingOnSQLFailure(t *testing.T) {
	db, ctx := testDatabase(t)
	bad := "CREATE TABLE partial_artifact(id int); SELECT missing_migration_function();"
	plan := []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "broken", fmt.Sprintf("%x", sha256.Sum256([]byte(bad))), bad}}
	if err := apply(ctx, db, plan); err == nil {
		t.Fatal("expected SQL failure")
	}
	for _, name := range []string{"schema_migrations", "operations", "outbox_events", "partial_artifact"} {
		var absent bool
		if err := db.QueryRowContext(ctx, "SELECT to_regclass($1) IS NULL", name).Scan(&absent); err != nil || !absent {
			t.Fatalf("partial object %s: %v %v", name, absent, err)
		}
	}
	if err := Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
}
func TestCancellationWhileWaitingForMigrationLock(t *testing.T) {
	db, ctx := testDatabase(t)
	holder, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Rollback()
	if _, err = holder.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", advisoryKey); err != nil {
		t.Fatal(err)
	}
	bounded, cancel := context.WithTimeout(ctx, 150*time.Millisecond)
	defer cancel()
	started := time.Now()
	err = Apply(bounded, db)
	if err == nil || bounded.Err() == nil || time.Since(started) > 3*time.Second {
		t.Fatalf("cancellation did not bound wait: %v", err)
	}
	if err = holder.Rollback(); err != nil {
		t.Fatal(err)
	}
	if err = Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
}

func TestTemporaryLedgerCannotShadowSelectedSchema(t *testing.T) {
	db, ctx := testDatabase(t)
	// A single pooled connection preserves this session's temporary relation.
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `CREATE TEMP TABLE schema_migrations (
 version bigint PRIMARY KEY, name text, sha256 text,
 applied_at timestamptz DEFAULT clock_timestamp());
 INSERT INTO pg_temp.schema_migrations(version,name,sha256) VALUES(99,'temporary','untrusted')`); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	var persistent int
	var temporary int
	// The caller search_path is restored after commit. Schema qualification is
	// intentional: the temporary ledger should remain present but be untouched.
	var schema string
	if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&schema); err != nil {
		t.Fatal(err)
	}
	// schema is a generated lowercase test identifier, not external input.
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM "+schema+".schema_migrations WHERE version=1 AND sha256=$1", Version1SHA256).Scan(&persistent); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM pg_temp.schema_migrations WHERE version=99 AND sha256='untrusted'").Scan(&temporary); err != nil {
		t.Fatal(err)
	}
	if persistent != 1 || temporary != 1 {
		t.Fatalf("persistent=%d temporary=%d", persistent, temporary)
	}
	if err := Apply(ctx, db); err != nil {
		t.Fatalf("replay with temp ledger: %v", err)
	}
}

func TestTemporarySelectedSchemaRejected(t *testing.T) {
	db, ctx := testDatabase(t)
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, "CREATE TEMP TABLE ensure_temp_exists(id int); SET search_path TO pg_temp"); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, db); err == nil {
		t.Fatal("temporary selected schema accepted")
	}
	var absent bool
	if err := db.QueryRowContext(ctx, "SELECT to_regclass('pg_temp.schema_migrations') IS NULL").Scan(&absent); err != nil || !absent {
		t.Fatalf("temporary ledger created: %v %v", absent, err)
	}
}

func seedVersionOne(t *testing.T, db *sql.DB, ctx context.Context) {
	t.Helper()
	if err := apply(ctx, db, []migration{{1, "operations", Version1SHA256, operationsSQL}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status)
 VALUES('legacy-op','project','create','legacy',decode(repeat('ab',32),'hex'),'{}','running');
 INSERT INTO outbox_events(id,operation_id,event_type,payload,lease_owner,lease_token,lease_until)
 VALUES('legacy-event','legacy-op','operation.requested','{}','worker',7,clock_timestamp()+interval '1 minute')`); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeVersionOnePreservesRowsAndLeases(t *testing.T) {
	db, ctx := testDatabase(t)
	seedVersionOne(t, db, ctx)
	var leaseBefore time.Time
	if err := db.QueryRowContext(ctx, "SELECT lease_until FROM outbox_events WHERE id='legacy-event'").Scan(&leaseBefore); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	var status, owner string
	var revision, eventRevision, token int64
	var leaseAfter time.Time
	if err := db.QueryRowContext(ctx, `SELECT o.status,o.revision,e.operation_revision,e.lease_owner,e.lease_token,e.lease_until
 FROM operations o JOIN outbox_events e ON e.operation_id=o.id WHERE o.id='legacy-op'`).Scan(&status, &revision, &eventRevision, &owner, &token, &leaseAfter); err != nil {
		t.Fatal(err)
	}
	if !leaseAfter.Equal(leaseBefore) {
		t.Fatalf("lease expiry changed: before=%s after=%s", leaseBefore, leaseAfter)
	}
	if status != "running" || revision != 0 || eventRevision != 0 || owner != "worker" || token != 7 {
		t.Fatalf("upgrade changed legacy state: %s %d %d %s %d", status, revision, eventRevision, owner, token)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO operation_transitions(operation_id,transition_key,request_sha256,expected_revision,resulting_revision,target_status)
 VALUES('legacy-op','finish',decode(repeat('cd',32),'hex'),0,1,'succeeded');
 INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload)
 VALUES('transition-event','legacy-op','operation.transitioned',1,'{}')`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload)
 VALUES('duplicate-transition','legacy-op','operation.transitioned',1,'{}')`); err == nil {
		t.Fatal("duplicate revision event accepted")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload)
 VALUES('wrong-revision','legacy-op','operation.requested',2,'{}')`); err == nil {
		t.Fatal("requested event accepted nonzero revision")
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload)
 VALUES('invalid-zero-transition','legacy-op','operation.transitioned',0,'{}')`); err == nil {
		t.Fatal("transition event accepted zero revision")
	}
	if err := Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
}

func TestFailedUpgradeRollsBackOnlyNewChanges(t *testing.T) {
	db, ctx := testDatabase(t)
	seedVersionOne(t, db, ctx)
	// Force failure after migration2 first adds operations.revision.
	if _, err := db.ExecContext(ctx, "CREATE TABLE operation_transitions(injected bool)"); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, db); err == nil {
		t.Fatal("expected migration2 failure")
	}
	var ledger int
	var revisionAbsent bool
	var eventCount int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM schema_migrations").Scan(&ledger); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema=current_schema() AND table_name='operations' AND column_name='revision')`).Scan(&revisionAbsent); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM outbox_events WHERE id='legacy-event' AND lease_token=7").Scan(&eventCount); err != nil {
		t.Fatal(err)
	}
	if ledger != 1 || !revisionAbsent || eventCount != 1 {
		t.Fatalf("partial upgrade: ledger=%d revisionAbsent=%v eventCount=%d", ledger, revisionAbsent, eventCount)
	}
	if _, err := db.ExecContext(ctx, "DROP TABLE operation_transitions"); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeVersionTwoAddsAuthWithoutChangingOperations(t *testing.T) {
	db, ctx := testDatabase(t)
	if err := apply(ctx, db, []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status,revision)
 VALUES('prior-auth-op','legacy-project','create','legacy-auth',decode(repeat('ab',32),'hex'),'{}','running',3)`); err != nil {
		t.Fatal(err)
	}
	if err := Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	var revision int64
	if err := db.QueryRowContext(ctx, "SELECT revision FROM operations WHERE id='prior-auth-op'").Scan(&revision); err != nil || revision != 3 {
		t.Fatalf("operation changed: %d %v", revision, err)
	}
	for _, name := range []string{"auth_bootstrap", "auth_users", "projects", "project_memberships", "auth_sessions"} {
		var found bool
		if err := db.QueryRowContext(ctx, "SELECT to_regclass($1) IS NOT NULL", name).Scan(&found); err != nil || !found {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
	if err := Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
}
