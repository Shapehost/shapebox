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
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set isolated SHAPEBOX_TEST_DATABASE_URL")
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
	// The fixture pool gets its own copy: stdlib.OpenDB copies ConnConfig
	// shallowly, so the admin pool would otherwise share RuntimeParams.
	config = config.Copy()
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
	requireAdminUntagged(t, ctx, admin, schema)
	return db, ctx
}

// Version 47 adds machine_reservations.reboot_compute_release_receipt (and
// version 63 reboot_storage_release_receipt) as a
// nullable jsonb column with no default or backfill, so upgrade-preservation
// snapshots exclude that key from their whole-row comparison. They must still
// prove the upgrade never manufactures a reboot compute-release receipt for a
// reservation that existed before the column did.
func requireUpgradeRebootReceiptsAbsent(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	var receipts int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM machine_reservations WHERE reboot_compute_release_receipt IS NOT NULL`).Scan(&receipts); err != nil || receipts != 0 {
		t.Fatal("upgrade manufactured reboot compute-release receipts", receipts, err)
	}
	// Version 63 adds reboot_storage_release_receipt the same way and must
	// never manufacture a storage release or typed collection either.
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM machine_reservations WHERE reboot_storage_release_receipt IS NOT NULL)+(SELECT count(*) FROM machine_reboot_collections)`).Scan(&receipts); err != nil || receipts != 0 {
		t.Fatal("upgrade manufactured reboot storage releases", receipts, err)
	}
	// Version 68 adds machine_incarnations.transition_canceled_at and
	// checkpoint_transition_attempts.admitted_from the same way: the upgrade
	// must never mark an incarnation canceled, record a pre-admission state or
	// write a cancellation.
	if err := db.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM machine_incarnations WHERE transition_canceled_at IS NOT NULL)+(SELECT count(*) FROM checkpoint_transition_attempts WHERE admitted_from IS NOT NULL)+(SELECT count(*) FROM checkpoint_transition_cancellations)`).Scan(&receipts); err != nil || receipts != 0 {
		t.Fatal("upgrade manufactured transition cancellation records", receipts, err)
	}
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
	if err := db.QueryRowContext(ctx, "SELECT count(*), (SELECT sha256 FROM schema_migrations WHERE version=$1) FROM schema_migrations", Version).Scan(&count, &checksum); err != nil || int64(count) != Version || checksum != SHA256 {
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
				if _, err := db.ExecContext(ctx, "INSERT INTO schema_migrations(version,name,sha256) VALUES($1,'future',$2)", Version+1, SHA256); err != nil {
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

func TestArtifactPolicyUpgradePreservesVersionSixEvidenceWithoutApprovingNodes(t *testing.T) {
	db, ctx := testDatabase(t)
	prior := []migration{{1, "operations", Version1SHA256, operationsSQL}, {2, "operation_transitions", Version2SHA256, transitionsSQL}, {3, "auth", Version3SHA256, authSQL}, {4, "node_enrollment", Version4SHA256, enrollmentSQL}, {5, "node_rotation", Version5SHA256, rotationSQL}, {6, "node_qualification", Version6SHA256, qualificationSQL}}
	if err := apply(ctx, db, prior); err != nil {
		t.Fatal(err)
	}
	seedQualifiedNode(t, ctx, db)
	snapshot := func() [3]string {
		t.Helper()
		var rows [3]string
		for i, query := range []string{`SELECT (jsonb_build_object('upgrade_heartbeat',NULL) || to_jsonb(n))::text FROM nodes n WHERE id='upgrade-node'`, `SELECT (to_jsonb(c)-'issuer_sha256')::text FROM node_certificates c WHERE node_id='upgrade-node'`, `SELECT (to_jsonb(q)-'retired_at'-'retirement_key')::text FROM node_qualifications q WHERE node_id='upgrade-node'`} {
			if err := db.QueryRowContext(ctx, query).Scan(&rows[i]); err != nil {
				t.Fatal(err)
			}
		}
		return rows
	}
	before := snapshot()
	for iteration := 0; iteration < 2; iteration++ {
		if err := Apply(ctx, db); err != nil {
			t.Fatal(err)
		}
		if after := snapshot(); after != before {
			t.Fatal("upgrade or replay changed existing node, certificate, or qualification records")
		}
		var state, scope string
		var current, approved bool
		if err := db.QueryRowContext(ctx, `SELECT state,readiness_scope,linux_smoke_current,artifact_policy_approved FROM node_inventory WHERE id='upgrade-node'`).Scan(&state, &scope, &current, &approved); err != nil {
			t.Fatal(err)
		}
		if state != "Validating" || scope != "" || !current || approved {
			t.Fatalf("unexpected upgrade inventory: state=%s scope=%s current=%v approved=%v", state, scope, current, approved)
		}
		var policies int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM node_artifact_policies`).Scan(&policies); err != nil {
			t.Fatal(err)
		}
		if policies != 0 {
			t.Fatal("upgrade manufactured artifact approvals", policies)
		}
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

func seedQualifiedNode(t *testing.T, ctx context.Context, db *sql.DB) {
	t.Helper()
	statements := []string{
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after,last_sequence,capabilities,last_heartbeat_at,reported_generation,qualification_epoch) VALUES('upgrade-node','lab','123',decode(repeat('ab',32),'hex'),clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour',17,'{"os":"linux","reported_only":true}',clock_timestamp(),repeat('a',64),3)`,
		`INSERT INTO node_certificates(fingerprint,node_id,serial,certificate_pem,not_before,not_after,status) SELECT cert_fingerprint,id,cert_serial,decode('1234','hex'),cert_not_before,cert_not_after,'active' FROM nodes WHERE id='upgrade-node'`,
		`INSERT INTO node_qualifications(id,node_id,request_key,epoch,generation_sha256,receipt_sha256,receipt,accepted_at,valid_until) VALUES(repeat('b',32),'upgrade-node',repeat('c',32),3,repeat('a',64),repeat('d',64),jsonb_build_object('host_generation',jsonb_build_object('preflight_policy_sha256',repeat('e',64),'artifacts',jsonb_build_object('architecture','amd64','helper',repeat('1',64),'firecracker',repeat('2',64),'jailer',repeat('3',64),'kernel',repeat('4',64),'rootfs',repeat('5',64),'data_disk',repeat('6',64))),'evidence',jsonb_build_object('storage',jsonb_build_object('mode','xfs_reflink_v1','probe_bytes',1048576,'clone_verified',true,'independent_writes',true,'reopened_verified',true,'root_image_cloned',true,'data_image_cloned',true,'source_images_unchanged',true))),clock_timestamp(),clock_timestamp()+interval '30 minutes')`,
		`UPDATE nodes SET qualification_id=repeat('b',32),qualification_valid_until=clock_timestamp()+interval '30 minutes' WHERE id='upgrade-node'`,
	}
	for _, statement := range statements {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
}
