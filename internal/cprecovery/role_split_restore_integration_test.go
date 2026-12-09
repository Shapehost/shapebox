package cprecovery

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/shapehost/shapebox/internal/audit"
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
	pgBin := os.Getenv("AGENTS_CLOUD_TEST_POSTGRES_BIN")
	ctx := context.Background()

	// Source: owner migrates the public schema of its database and grants.
	srcDB, srcOwner, srcOwnerPW, srcRuntime, srcRuntimePW := splitRoles(s)
	owner := s.open(s.url(srcDB, srcOwner, srcOwnerPW, ""))
	if _, err := migrations.ApplyForRuntime(ctx, owner, srcRuntime, 0); err != nil {
		t.Fatal(err)
	}
	runtime := s.open(s.url(srcDB, srcRuntime, srcRuntimePW, ""))
	if err := migrations.CheckRuntimeRole(ctx, runtime, srcRuntime); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true)`,
		`INSERT INTO projects(id,name) VALUES('project','Project')`,
	} {
		if _, err := runtime.ExecContext(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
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
	if _, err = migrations.ApplyForRuntime(ctx, tgtOwnerDB, tgtRuntime, 0); err != nil {
		t.Fatal("shapebox db migrate after restore", err)
	}
	if err = migrations.CheckRuntimeRole(ctx, tgtRuntimeDB, tgtRuntime); err != nil {
		t.Fatal(err)
	}
	receipt, err := LoadReceipt(target.cfg.RecoveryReceiptFile)
	if err != nil || receipt.CheckConfig(target.cfg) != nil || receipt.CheckDatabase(ctx, tgtRuntimeDB) != nil {
		t.Fatal("restored installation does not start as its runtime role", err)
	}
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
