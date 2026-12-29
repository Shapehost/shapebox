package cprecovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/operations"
	"github.com/shapehost/shapebox/migrations"
)

// splitRoles creates an owner (migration) role and a runtime role with the
// documented attributes, and a database the owner owns.
func splitRoles(s pgServer) (database, owner, ownerPW, runtime, runtimePW string) {
	owner, ownerPW = s.role(managedRestoreRole)
	runtime, runtimePW = s.role(managedRestoreRole)
	// Cleanups run in reverse: the database, and with it every grant to the
	// runtime role, is dropped before the roles.
	database = s.database(owner)
	return
}

// recordEvents appends n events through db as one action each.
func recordEvents(t *testing.T, ctx context.Context, db *sql.DB, from, n int) {
	t.Helper()
	for i := from; i < from+n; i++ {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = (audit.Recorder{}).RecordAndCommit(ctx, tx, audit.Admin("admin", "node.revoke", audit.OutcomeSucceeded).Target("", fmt.Sprintf("node-%d", i)).With("previous_state", "Validating")); err != nil {
			t.Fatal("append as the runtime role", err)
		}
	}
}

// Keep the command, both transitions and the newest runtime revision across
// a fenced restore. The older observation has the later wall clock.
func seedPrunedOperation(t *testing.T, ctx context.Context, runtime *sql.DB) func(*testing.T, *sql.DB) {
	t.Helper()
	store := operations.Store{DB: runtime}
	req := operations.Request{ProjectID: "project", Action: "machine.create", IdempotencyKey: "retained", DesiredState: json.RawMessage(`{"state":"running"}`)}
	op, fresh, err := store.Admit(ctx, req)
	if err != nil || !fresh {
		t.Fatal("source admission", fresh, err)
	}
	start := operations.TransitionRequest{ProjectID: op.ProjectID, OperationID: op.ID, Key: "start", Status: "running", ObservedState: json.RawMessage(`{"step":1}`)}
	first, fresh, err := store.Transition(ctx, start)
	if err != nil || !fresh {
		t.Fatal("source start", fresh, err)
	}
	finish := operations.TransitionRequest{ProjectID: op.ProjectID, OperationID: op.ID, Key: "finish", ExpectedRevision: first.Revision, Status: "succeeded", ObservedState: json.RawMessage(`{"step":2}`)}
	if _, fresh, err := store.Transition(ctx, finish); err != nil || !fresh {
		t.Fatal("source finish", fresh, err)
	}
	if _, err := runtime.ExecContext(ctx, `INSERT INTO outbox_events(id,operation_id,event_type,operation_revision,payload,created_at)
 VALUES ('superseded',$1,'machine.runtime_observed',1,'{"state":"running"}',now()-interval '2 days'),
 ('latest',$1,'machine.runtime_observed',2,'{"state":"stopped"}',now()-interval '3 days')`, op.ID); err != nil {
		t.Fatal(err)
	}
	history := func(t *testing.T, db *sql.DB, beforePrune bool) string {
		t.Helper()
		var rows string
		if err := db.QueryRowContext(ctx, `SELECT jsonb_agg(e ORDER BY e.id)::text FROM outbox_events e
 WHERE operation_id=$1 AND (NOT $2 OR id<>'superseded')
 HAVING count(*)=4 AND bool_or(event_type='operation.requested' AND operation_revision=0)
 AND count(*) FILTER (WHERE event_type='operation.transitioned')=2
 AND bool_or(event_type='machine.runtime_observed' AND operation_revision=2)`, op.ID, beforePrune).Scan(&rows); err != nil {
			t.Fatal("retained events", err)
		}
		return rows
	}
	want := history(t, runtime, true)
	for _, count := range []int64{1, 0} {
		if n, err := store.PruneRuntimeEvents(ctx, time.Hour, 1); err != nil || n != count {
			t.Fatal("source prune", n, err)
		}
	}
	if history(t, runtime, false) != want {
		t.Fatal("source prune changed retained events")
	}
	return func(t *testing.T, target *sql.DB) {
		t.Helper()
		if history(t, target, false) != want {
			t.Fatal("restore changed retained events")
		}
		restored := operations.Store{DB: target}
		if current, fresh, err := restored.Admit(ctx, req); err != nil || fresh || current.ID != op.ID || current.Status != "succeeded" || current.Revision != 2 {
			t.Fatal("restored admission replay", fresh, err)
		}
		if got, fresh, err := restored.Transition(ctx, start); err != nil || fresh || !reflect.DeepEqual(got, first) {
			t.Fatal("restored transition replay", fresh, err)
		}
		if n, err := restored.PruneRuntimeEvents(ctx, time.Hour, 1); err != nil || n != 0 || history(t, target, false) != want {
			t.Fatal("restored replay or prune changed retained events", n, err)
		}
	}
}

// TestRoleSplitBackupRestoreRoundTrip (SEC-07 Q12, K8; OPS-09): an
// installation with the database role split is backed up through its
// runtime role, restored by a fenced restore that logs in as the target's
// owner role from migration_database_url_file (the target's runtime role
// could not restore: it owns nothing), and the restored installation starts
// as its runtime role once ApplyForRuntime (`shapebox db migrate`) has written
// the grants the archive does not carry. The audit chain verifies across
// the restore, the restored runtime role appends to it and cannot change
// it, and the restore check still runs as a CREATEDB non-superuser.
func TestRoleSplitBackupRestoreRoundTrip(t *testing.T) {
	s := testServer(t)
	pgBin := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN")
	ctx := context.Background()

	// Source: owner migrates the public schema of its database and grants.
	srcDB, srcOwner, srcOwnerPW, srcRuntime, srcRuntimePW := splitRoles(s)
	owner := s.open(s.url(srcDB, srcOwner, srcOwnerPW, ""))
	if _, err := migrations.ApplyForRuntime(ctx, owner, srcRuntime, 7); err != nil {
		t.Fatal(err)
	}
	snapshotFloor, err := migrations.ReadSecurityFloor(ctx, owner)
	if err != nil || snapshotFloor.Floor != 7 {
		t.Fatal("source security floor", snapshotFloor, err)
	}
	runtime := s.open(s.url(srcDB, srcRuntime, srcRuntimePW, ""))
	if err := migrations.CheckRuntimeRole(ctx, runtime, srcRuntime); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true)`,
		`INSERT INTO projects(id,name) VALUES('project','Project')`,
		`INSERT INTO preview_customer_sites(registration,project_id,installation)
         VALUES('example.net','project',sha256('installation'::bytea))`,
		`INSERT INTO preview_customer_reservations(binding_id,project_id,installation,registration,generation,origin,actor_id,assignment_hash)
         SELECT repeat(n::text,32),'project',sha256('installation'::bytea),'example.net',n,
                'https://app'||n||'.example.net','admin',
                CASE WHEN n=2 THEN sha256('assignment'::bytea) END FROM generate_series(1,2) n`,
		`INSERT INTO preview_customer_challenges(binding_id,actor_id,issued_at,expires_at,challenge_hash)
         SELECT binding_id,'admin',1700000000,1700000060,sha256(binding_id::bytea)
         FROM preview_customer_reservations`,
		`INSERT INTO preview_customer_proofs(binding_id,actor_id,issued_at,expires_at,observed_at,verified_at,receipt_digest)
         SELECT binding_id,'admin',issued_at,expires_at,1700000010,1700000020,sha256('receipt'::bytea)
         FROM preview_customer_challenges WHERE binding_id=repeat('1',32)`,
		`INSERT INTO preview_customer_withdrawals(binding_id,actor_id,reason,withdrawn_at)
         VALUES(repeat('1',32),'admin','delegation_changed',TIMESTAMPTZ '2026-01-02 03:04:05.123456+00')`,
	} {
		if _, err := runtime.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	seedRetainedUpgrade(t, ctx, runtime)
	// Reuse the retained node and policy. The machine and its incarnation
	// have reciprocal foreign keys and must be seeded together.
	if _, err := runtime.ExecContext(ctx, `
 INSERT INTO machine_templates(id,issuer_user_id,request_key,request_sha256,name,pool,artifact_policy_id,
 vcpus,memory_mib,overhead_mib,disk_mib,snapshot_mib)
 VALUES('template','admin','template',sha256('template'),'Linux','lab',repeat('c',32),1,256,64,512,512);
 INSERT INTO operations(id,project_id,action,idempotency_key,request_sha256,desired_state,status)
 VALUES('create','project','machine.create','create',sha256('create'),'{}','succeeded');
 INSERT INTO machines(id,project_id,template_id,operation_id,current_operation_id,assignment_id,node_id,
 node_generation_sha256,generation,assignment_epoch,desired_state,observed_state)
 VALUES('machine','project','template','create','create','assignment',repeat('b',32),repeat('d',64),1,1,'stopped','stopped');
 INSERT INTO machine_incarnations(operation_id,machine_id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256)
 SELECT operation_id,id,node_id,assignment_id,generation,assignment_epoch,node_generation_sha256 FROM machines WHERE id='machine';
 INSERT INTO preview_routes(id,project_id,machine_id,user_id,auth_session_id,node_id,start_operation_id,assignment_id,
 expected_host,discovery,phase,request_key,request_sha256,created_at,expires_at,discovery_expires_at,customer_binding_id)
 VALUES(repeat('3',32),'project','machine','admin','session',repeat('b',32),'create','assignment',
 repeat('4',32)||'.app1.example.net','{}','pending_discovery','route',sha256('route'),
 to_timestamp(1700000021),to_timestamp(1700000060),to_timestamp(1700000051),repeat('1',32))`); err != nil {
		t.Fatal("seed historical customer preview route", err)
	}
	checkHistory := seedPrunedOperation(t, ctx, runtime)
	recordEvents(t, ctx, runtime, 1, 3)
	dir := privateDir(t)
	src := installation(t, dir, "https://cp.split.test")
	writeSecret(t, src.DatabaseURLFile, []byte(s.url(srcDB, srcRuntime, srcRuntimePW, "")+"\n"))
	src.DatabaseRuntimeRole, src.MigrationDatabaseURLFile = srcRuntime, filepath.Join(dir, "migration-url")
	writeSecret(t, src.MigrationDatabaseURLFile, []byte(s.url(srcDB, srcOwner, srcOwnerPW, "")+"\n"))
	if err := src.Validate(); err != nil {
		t.Fatal(err)
	}

	// The backup runs as the runtime role (database_url_file).
	backup := filepath.Join(privateDir(t), "backup")
	if _, err := Backup(ctx, BackupOptions{Config: src, Output: backup, PostgresBin: pgBin, Timeout: 5 * time.Minute}); err != nil {
		t.Fatal("backup as the runtime role", err)
	}

	// A later raise belongs only to the source. A fenced restore has no
	// independent memory of epochs reached after the backup (REL-05).
	if o, err := migrations.ApplyForRuntime(ctx, owner, srcRuntime, 9); err != nil || !o.Raised || o.Floor != 9 {
		t.Fatal("raise after backup", o, err)
	}

	// Target: its own owner and runtime roles.
	tgtDB, tgtOwner, tgtOwnerPW, tgtRuntime, tgtRuntimePW := splitRoles(s)
	target := newRestoreTarget(t, tgtDB, s.url(tgtDB, tgtRuntime, tgtRuntimePW, "public"))
	target.cfg.DatabaseRuntimeRole = tgtRuntime
	target.cfg.MigrationDatabaseURLFile = filepath.Join(filepath.Dir(target.cfg.DatabaseURLFile), "migration-url")
	writeSecret(t, target.cfg.MigrationDatabaseURLFile, []byte(s.url(tgtDB, tgtOwner, tgtOwnerPW, "public")+"\n"))
	raw, _ := json.Marshal(target.cfg)
	if err := os.WriteFile(target.configPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r, err := Restore(ctx, RestoreOptions{Backup: backup, TargetConfigPath: target.configPath, PostgresBin: pgBin, Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained, Timeout: 5 * time.Minute})
	if err != nil || !r.Completed {
		t.Fatal("restore as the target's owner role", err)
	}
	superTarget := s.open(s.url(tgtDB, "", "", ""))
	var foreign int
	if err = superTarget.QueryRow(`SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND (c.relowner<>$1::regrole OR c.relacl IS NOT NULL)`, tgtOwner).Scan(&foreign); err != nil || foreign != 0 {
		t.Fatal("restored objects not owned by the target owner role, or carrying grants", foreign, err)
	}
	tgtRuntimeDB := s.open(s.url(tgtDB, tgtRuntime, tgtRuntimePW, "public"))
	// The archive carries no grant: the runtime role cannot start yet.
	if err = migrations.CheckRuntimeRole(ctx, tgtRuntimeDB, tgtRuntime); !errors.Is(err, migrations.ErrRuntimeRole) {
		t.Fatal("runtime role passes before the grants", err)
	}
	tgtOwnerDB := s.open(s.url(tgtDB, tgtOwner, tgtOwnerPW, "public"))
	if got, err := migrations.ReadSecurityFloor(ctx, tgtOwnerDB); err != nil || got != snapshotFloor {
		t.Fatal("restore lost the archived floor or its timestamp", got, err)
	}
	// The owner reinstalls grants even at an older epoch. Report-only
	// detection must preserve the row and allow the runtime to read it.
	o, err := migrations.ApplyForRuntime(ctx, tgtOwnerDB, tgtRuntime, 6)
	if err != nil || o.Epoch != 6 || o.Floor != 7 || o.Raised || !o.WouldRefuse() {
		t.Fatal("shapebox db migrate after restore", o, err)
	}
	if got, err := migrations.ReadSecurityFloor(ctx, tgtRuntimeDB); err != nil || got != snapshotFloor {
		t.Fatal("restored runtime floor", got, err)
	}
	var denied *pgconn.PgError
	if _, err := tgtRuntimeDB.ExecContext(ctx, "UPDATE release_security_floor SET security_floor=8"); !errors.As(err, &denied) || denied.Code != "42501" {
		t.Fatal("restored runtime can raise the floor", err)
	}
	if _, err := tgtOwnerDB.ExecContext(ctx, "UPDATE release_security_floor SET security_floor=6"); !errors.As(err, &denied) || denied.Code != "23514" || denied.ConstraintName != "release_security_floor_monotonic" {
		t.Fatal("restored floor lacks monotonic protection", err)
	}
	if o, err := migrations.ApplyForRuntime(ctx, tgtOwnerDB, tgtRuntime, 8); err != nil || !o.Raised || o.Floor != 8 || o.WouldRefuse() {
		t.Fatal("raise on restored target", o, err)
	}
	if got, err := migrations.ReadSecurityFloor(ctx, tgtRuntimeDB); err != nil || got.Floor != 8 {
		t.Fatal("target floor after raise", got, err)
	}
	if got, err := migrations.ReadSecurityFloor(ctx, runtime); err != nil || got.Floor != 9 {
		t.Fatal("restore changed source floor", got, err)
	}
	if err = migrations.CheckRuntimeRole(ctx, tgtRuntimeDB, tgtRuntime); err != nil {
		t.Fatal(err)
	}
	// The target must retain both generations, including the superseded
	// hostname. Neither row authorizes the target to serve a preview.
	var reservations bool
	if err := tgtRuntimeDB.QueryRowContext(ctx, `SELECT count(*)=2 AND
     bool_and(binding_id=repeat(generation::text,32) AND actor_id='admin'
       AND origin='https://app'||generation||'.example.net'
       AND assignment_hash IS NOT DISTINCT FROM CASE WHEN generation=2 THEN sha256('assignment'::bytea) END)
     FROM preview_customer_reservations JOIN preview_customer_sites
     USING(registration,project_id,installation) WHERE registration='example.net'
       AND project_id='project' AND installation=sha256('installation'::bytea)
       AND generation IN (1,2)`).Scan(&reservations); err != nil || !reservations {
		t.Fatal("restored preview registration history", err)
	}
	var proofs bool
	if err := tgtRuntimeDB.QueryRowContext(ctx, `SELECT count(*)=2 AND count(p.binding_id)=1 AND
 bool_and(c.challenge_hash=sha256(c.binding_id::bytea) AND c.issued_at=1700000000 AND c.expires_at=1700000060 AND
 CASE WHEN c.binding_id=repeat('1',32) THEN p.binding_id IS NOT NULL AND p.receipt_digest=sha256('receipt'::bytea)
 AND p.observed_at=1700000010 AND p.verified_at=1700000020 ELSE p.binding_id IS NULL END)
 FROM preview_customer_challenges c LEFT JOIN preview_customer_proofs p USING(binding_id)`).Scan(&proofs); err != nil || !proofs {
		t.Fatal("restored preview proof history", err)
	}
	// Only the historical binding was withdrawn.
	var withdrawals bool
	if err := tgtRuntimeDB.QueryRowContext(ctx, `SELECT count(*)=1 AND
 count(*) FILTER (WHERE binding_id=repeat('1',32) AND actor_id='admin'
 AND reason='delegation_changed' AND withdrawn_at=TIMESTAMPTZ '2026-01-02 03:04:05.123456+00')=1
 FROM preview_customer_withdrawals`).Scan(&withdrawals); err != nil || !withdrawals {
		t.Fatal("restored preview withdrawal history", err)
	}
	// The expired route still names generation one and its withdrawn proof.
	// It cannot silently follow the newer reservation or become a shared route.
	var bound bool
	if err := tgtRuntimeDB.QueryRowContext(ctx, `SELECT r.project_id='project' AND r.machine_id='machine'
 AND r.expected_host=repeat('4',32)||'.app1.example.net' AND r.customer_binding_id=repeat('1',32)
 AND b.generation=1 AND b.origin='https://app1.example.net'
 AND p.receipt_digest=sha256('receipt') AND w.reason='delegation_changed'
 FROM preview_routes r JOIN preview_customer_reservations b
 ON (r.customer_binding_id,r.project_id)=(b.binding_id,b.project_id)
 JOIN preview_customer_proofs p ON p.binding_id=b.binding_id
 JOIN preview_customer_withdrawals w ON w.binding_id=b.binding_id
 WHERE r.id=repeat('3',32)`).Scan(&bound); err != nil || !bound {
		t.Fatal("restored preview route lost its withdrawn binding", err)
	}
	for _, change := range []string{"customer_binding_id=NULL", "customer_binding_id=repeat('2',32)", "expected_host=repeat('4',32)||'.app2.example.net'"} {
		var rejected *pgconn.PgError
		if _, err := tgtRuntimeDB.ExecContext(ctx, "UPDATE preview_routes SET "+change+" WHERE id=repeat('3',32)"); !errors.As(err, &rejected) ||
			rejected.Code != "23514" || rejected.ConstraintName != "preview_customer_route_immutable" {
			t.Fatal("restored customer route identity protection", change, err)
		}
	}
	var retained bool
	if err := tgtRuntimeDB.QueryRowContext(ctx, `SELECT n.state='Revoked' AND h.sequence=1
 AND h.head_sha256=sha256(u.canonical_entry) AND u.envelope=decode('00ff01','hex')
 AND o.authorization_state='voided' AND o.receipt=decode('00ff02','hex')
 FROM node_upgrade_heads h JOIN node_service_upgrades u USING(node_id,install_receipt_sha256,sequence)
 JOIN node_upgrade_outcomes o USING(node_id,install_receipt_sha256,sequence)
 JOIN nodes n ON n.id=h.node_id WHERE h.node_id=repeat('b',32)`).Scan(&retained); err != nil || !retained {
		t.Fatal("restored issuer evidence or node fence", err)
	}
	for _, statement := range []string{
		"DELETE FROM publication_restore_attempts", "UPDATE publication_restore_attempts SET class=class",
		"DELETE FROM preview_customer_challenges", "DELETE FROM preview_customer_proofs",
		"DELETE FROM preview_customer_withdrawals", "UPDATE preview_customer_withdrawals SET reason=reason",
		"DELETE FROM preview_customer_sites", "UPDATE preview_customer_reservations SET origin=origin",
		"UPDATE node_service_upgrades SET envelope=envelope", "DELETE FROM node_upgrade_outcomes", "DELETE FROM node_upgrade_heads",
	} {
		var denied *pgconn.PgError
		if _, err := tgtRuntimeDB.ExecContext(ctx, statement); !errors.As(err, &denied) || denied.Code != "42501" {
			t.Fatal("restored issuer permissions", statement, err)
		}
	}
	receipt, err := LoadReceipt(target.cfg.RecoveryReceiptFile)
	if err != nil || receipt.CheckConfig(target.cfg) != nil || receipt.CheckDatabase(ctx, tgtRuntimeDB) != nil {
		t.Fatal("restored installation does not start as its runtime role", err)
	}
	t.Run("pruned outbox replay", func(t *testing.T) { checkHistory(t, tgtRuntimeDB) })
	v, err := audit.VerifyDatabase(ctx, tgtRuntimeDB, 1, true)
	if err != nil || v.Result != audit.ResultPassUnanchoredTail || v.LastSeq != 3 {
		t.Fatalf("restored chain: %+v %v", v, err)
	}
	recordEvents(t, ctx, tgtRuntimeDB, 4, 1)
	var pg *pgconn.PgError
	if _, err = tgtRuntimeDB.ExecContext(ctx, `UPDATE audit_events SET details='{}'`); !errors.As(err, &pg) || pg.Code != "42501" {
		t.Fatal("restored runtime role updated audit rows", err)
	}
	if _, err = tgtRuntimeDB.ExecContext(ctx, `ALTER TABLE audit_events DISABLE TRIGGER ALL`); !errors.As(err, &pg) || pg.Code != "42501" {
		t.Fatal("restored runtime role disabled the audit triggers", err)
	}
	// SEC-91: the migrate run after the restore took TEMPORARY on the
	// restored database away from PUBLIC.
	if _, err = tgtRuntimeDB.ExecContext(ctx, `CREATE TEMP TABLE audit_events(seq bigint)`); !errors.As(err, &pg) || pg.Code != "42501" {
		t.Fatal("restored runtime role created a temporary audit table", err)
	}
	if v, err = audit.VerifyDatabase(ctx, tgtRuntimeDB, 1, true); err != nil || v.Result != audit.ResultPassUnanchoredTail || v.LastSeq != 4 {
		t.Fatalf("chain after the restored append: %+v %v", v, err)
	}

	// A restore that logs in as the runtime role is refused before any
	// write: the runtime role owns nothing.
	t.Run("runtime role cannot restore", func(t *testing.T) {
		db2, _, _, rt2, rt2PW := splitRoles(s)
		other := newRestoreTarget(t, db2, s.url(db2, rt2, rt2PW, "public"))
		_, err := Restore(ctx, RestoreOptions{Backup: backup, TargetConfigPath: other.configPath, PostgresBin: pgBin, Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained, Timeout: 5 * time.Minute})
		if p := privilegeError(t, err, "OWNER"); p.Stage != "target_preflight" {
			t.Fatalf("%+v", *p)
		}
		other.untouched(t, s, "public")
	})

	t.Run("restore check as a CREATEDB non-superuser", func(t *testing.T) {
		role, pw := s.role(managedVerifyRole)
		verify := filepath.Join(privateDir(t), "verify.url")
		writeSecret(t, verify, []byte(s.url("postgres", role, pw, "")+"\n"))
		rc, err := VerifyRestore(ctx, RestoreCheckOptions{Backup: backup, DatabaseURLFile: verify, PostgresBin: pgBin, Timeout: 5 * time.Minute})
		if err != nil || !rc.Dropped || rc.Tables < 70 {
			t.Fatal("restore check", err, rc)
		}
	})
}

// Opaque synthetic evidence tests byte retention and permissions, never a
// valid grant. Keep a voided completion across the fenced restore.
func seedRetainedUpgrade(t *testing.T, ctx context.Context, runtime *sql.DB) {
	t.Helper()
	tx, err := runtime.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, q := range []string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES(repeat('a',32),'issuer@example.test','unused',true)`,
		`INSERT INTO nodes(id,pool,cert_serial,cert_fingerprint,cert_not_before,cert_not_after)
 VALUES(repeat('b',32),'lab','serial',sha256('node'),now(),now()+interval '1 hour')`,
		`INSERT INTO node_artifact_policies(id,issuer_user_id,request_key,pool,manifest,manifest_sha256)
 VALUES(repeat('c',32),repeat('a',32),repeat('d',32),'lab','{}',repeat('e',64))`,
		`INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 VALUES(repeat('b',32),sha256('install'),sha256('key'),
 sha256(convert_to('linux_node_service_upgrade_issuer/v1','UTF8')||decode('00','hex')||
 convert_to(repeat('b',32)||encode(sha256('install'),'hex'),'UTF8')))`,
		`INSERT INTO node_service_upgrades(node_id,install_receipt_sha256,sequence,grant_id,admin_id,
 request_key_sha256,request_sha256,parent_sha256,canonical_entry,envelope,envelope_sha256,
 generation_sha256,manifest_sha256,policy_id,issued_at,expires_at)
 SELECT node_id,install_receipt_sha256,1,repeat('e',32),repeat('a',32),sha256('request'),sha256('inputs'),
 head_sha256,'entry',decode('00ff01','hex'),sha256(decode('00ff01','hex')),sha256('generation'),
 sha256('manifest'),repeat('c',32),now()-interval '10 minutes',now()+interval '10 minutes' FROM node_upgrade_heads`,
		`INSERT INTO node_upgrade_outcomes(node_id,install_receipt_sha256,sequence)
 SELECT node_id,install_receipt_sha256,1 FROM node_upgrade_heads`,
		`UPDATE node_upgrade_heads SET sequence=1,canonical_bytes=5,head_sha256=sha256('entry'),last_issued_at=now()-interval '10 minutes'`,
		`UPDATE node_upgrade_outcomes SET voided_at=now()-interval '5 minutes',void_reason='maintenance_changed'`,
		`UPDATE node_upgrade_outcomes SET reported_at=now(),report_sha256=sha256(decode('00ff02','hex')),receipt=decode('00ff02','hex'),authorization_state='voided'`,
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}
