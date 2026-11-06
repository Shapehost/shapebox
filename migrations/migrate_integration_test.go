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
	if err := db.QueryRowContext(ctx, "SELECT count(*), min(sha256) FROM schema_migrations").Scan(&count, &checksum); err != nil || count != 1 || checksum != SHA256 {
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
	plan := []migration{{1, "operations", SHA256, operationsSQL}, {2, "broken", fmt.Sprintf("%x", sha256.Sum256([]byte(bad))), bad}}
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
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM "+schema+".schema_migrations WHERE version=1 AND sha256=$1", SHA256).Scan(&persistent); err != nil {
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
