package cprecovery

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
)

func clusterID(t *testing.T, s pgServer) string {
	t.Helper()
	var id string
	if err := s.admin.QueryRow("SELECT system_identifier::text FROM pg_control_system()").Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestSealedMetadataAcrossClusters keeps only the sealed copy, its digest and
// the separate encryption key across source teardown. The digest below checks
// actual project and membership contents in addition to the backup row counts.
func TestSealedMetadataAcrossClusters(t *testing.T) {
	testSealedMetadataAcrossClusters(t, 0, false)
}

// Keep the larger fixture independent of the normal two-cluster test budget.
func TestSealedOperationHistoryAcrossClusters(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_RECOVERY_HISTORY") != "1" {
		t.Skip("set SHAPEBOX_TEST_RECOVERY_HISTORY=1 for 300,000 additional metadata rows")
	}
	testSealedMetadataAcrossClusters(t, 50_000, false)
}

func TestSealedRecoveryAfterKeyCollision(t *testing.T) {
	testSealedMetadataAcrossClusters(t, 0, true)
}

func testSealedMetadataAcrossClusters(t *testing.T, operations int, interrupt bool) {
	restoreURL := os.Getenv("SHAPEBOX_TEST_RESTORE_DATABASE_URL")
	if restoreURL == "" {
		t.Skip("separate disposable PostgreSQL restore server required")
	}
	source, target := testServer(t), testServerAt(t, restoreURL)
	if clusterID(t, source) == clusterID(t, target) {
		t.Fatal("source and restore must use independent PostgreSQL clusters")
	}
	const projects = 20000
	contents := func(db *sql.DB) string {
		t.Helper()
		var n, users int
		var digest string
		err := db.QueryRow(`SELECT count(*), count(DISTINCT u.id), encode(sha256(convert_to(string_agg(
 jsonb_build_array(p.id,p.name,u.id,u.email,m.role)::text, E'\n' ORDER BY p.id COLLATE "C"),'UTF8')),'hex')
 FROM projects p JOIN project_memberships m ON m.project_id=p.id JOIN auth_users u ON u.id=m.user_id`).Scan(&n, &users, &digest)
		if err != nil || n != projects || users != 500 {
			t.Fatal("membership inventory", n, users, err)
		}
		return digest
	}
	pgBin := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN")
	sealed := filepath.Join(privateDir(t), sealedFile)
	key := filepath.Join(privateDir(t), "backup.key")
	if err := GenerateWrappingKey(key); err != nil {
		t.Fatal(err)
	}
	var dbName, manifest, expected string
	if !t.Run("source", func(t *testing.T) {
		// Scope all source databases, connections, authority keys and
		// plaintext backup files to this subtest.
		s := testServer(t)
		server, name := publicSourceDB(t, s, `INSERT INTO auth_users(id,email,password_hash,platform_admin)
 SELECT 'user-'||i,'user-'||i||'@example.test','unused',false FROM generate_series(0,499) AS i`)
		dbName = name
		db := s.open(s.url(name, "", "", ""))
		if _, err := db.Exec(`WITH inserted AS (
 INSERT INTO projects(id,name)
 SELECT md5(i::text),encode(sha256(convert_to(i::text,'UTF8')),'hex')
 FROM generate_series(1,$1::integer) AS i RETURNING id)
 INSERT INTO project_memberships(project_id,user_id,role)
 SELECT id,'user-'||(row_number() OVER (ORDER BY id)%500),'viewer' FROM inserted`, projects); err != nil {
			t.Fatal(err)
		}
		if interrupt {
			if _, err := db.Exec(`INSERT INTO auth_sessions(id,user_id,token_hash,expires_at)
 VALUES('old-session','admin',sha256('fixture'::bytea),clock_timestamp()+interval '1 day')`); err != nil {
				t.Fatal(err)
			}
		}
		if operations > 0 {
			seedRecoveryHistory(t, db, projects, operations)
			checkRecoveryHistory(t, db, operations)
		}
		expected = contents(db)
		cfg, err := config.Load(server)
		if err != nil {
			t.Fatal(err)
		}
		dir := filepath.Join(privateDir(t), "backup")
		m, err := Backup(t.Context(), BackupOptions{Config: cfg, Output: dir, PostgresBin: pgBin, Timeout: 5 * time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		verified, err := VerifyBackup(dir)
		if err != nil {
			t.Fatal(err)
		}
		manifest = verified.ManifestSHA256
		if _, err := db.Exec("UPDATE project_memberships SET role='operator' WHERE project_id=md5('1')"); err != nil || contents(db) == expected {
			t.Fatal("post-backup marker", err)
		}
		file, _, err := SealBackup(dir, key, manifest)
		if err != nil || file.Bytes <= 2*sealFrame {
			t.Fatal("expected a multi-frame sealed archive", file.Bytes, err)
		}
		if err := os.Rename(filepath.Join(dir, sealedFile), sealed); err != nil {
			t.Fatal(err)
		}
		t.Logf("backup tables=%d rows=%d sealed_bytes=%d", m.Inventory.Tables, m.Inventory.Rows, file.Bytes)
	}) {
		return
	}
	var exists bool
	if err := source.admin.QueryRow("SELECT EXISTS(SELECT FROM pg_database WHERE datname=$1)", dbName).Scan(&exists); err != nil || exists {
		t.Fatal("source database still present or cleanup unconfirmed", err)
	}
	var partial KeyIdentity
	if interrupt {
		if !t.Run("partial_key_installation", func(t *testing.T) {
			opened := filepath.Join(privateDir(t), "opened")
			if _, err := OpenSealed(sealed, key, manifest, opened); err != nil {
				t.Fatal(err)
			}
			server := testServerAt(t, restoreURL)
			owner, pw := server.role(managedRestoreRole)
			partial = checkInterruptedKeyInstall(t, server, owner, pw, opened, manifest, pgBin)
		}) {
			return
		}
	}
	started := time.Now()
	backup := filepath.Join(privateDir(t), "opened")
	if got, err := OpenSealed(sealed, key, manifest, backup); err != nil || got != manifest {
		t.Fatal("open retained copy", err)
	}
	owner, pw := target.role(managedRestoreRole)
	name := target.database(owner)
	dsn := target.url(name, owner, pw, "public")
	fresh := newRestoreTarget(t, name, dsn)
	r, err := Restore(t.Context(), RestoreOptions{Backup: backup, TargetConfigPath: fresh.configPath, PostgresBin: pgBin,
		Mode: ModeFenced, SourceExecutionKey: SourceExecutionKeyRetained, Timeout: 5 * time.Minute})
	if err != nil || !r.Completed || r.BackupManifestSHA256 != manifest {
		t.Fatal("restore retained copy", err)
	}
	db := target.open(dsn)
	receipt, err := LoadReceipt(fresh.cfg.RecoveryReceiptFile)
	if err != nil || receipt.BackupManifestSHA256 != manifest || receipt.CheckConfig(fresh.cfg) != nil || receipt.CheckDatabase(t.Context(), db) != nil {
		t.Fatal("restored installation receipt", err)
	}
	if interrupt {
		if receipt.Fencing == nil || receipt.Fencing.RevokedSessions != 1 {
			t.Fatal("fresh recovery did not fence the source session")
		}
		_, installed, err := loadInstallationKeys(fresh.cfg)
		if err != nil || installed != receipt.Keys || installed.sharesKey(partial) {
			t.Fatal("fresh recovery needs independent keys matching the receipt", err)
		}
	}
	if contents(db) != expected {
		t.Fatal("restored project memberships differ from the snapshot")
	}
	if operations > 0 {
		checkRecoveryHistory(t, db, operations)
	}
	t.Logf("matched %d project memberships after source removal, snapshot age at open=%s, open through content verification=%s",
		projects, started.Sub(receipt.SourceSnapshotAt), time.Since(started))
}

// Generate terminal operations, two transitions and three delivered events
// per operation. This tests metadata recovery without creating real work.
func seedRecoveryHistory(t *testing.T, db *sql.DB, projects, operations int) {
	t.Helper()
	_, err := db.ExecContext(t.Context(), `INSERT INTO operations
 (id, project_id, action, idempotency_key, request_sha256, desired_state, observed_state, status, revision)
 SELECT md5('op-'||i),md5((1+(i-1)%$1::int)::text),'fixture','request-'||i,
 sha256(convert_to('request-'||i,'UTF8')), jsonb_build_object('ordinal',i),
 jsonb_build_object('result',md5(i::text)), 'succeeded',2
 FROM generate_series(1,$2::int) AS i`, projects, operations)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(t.Context(), `INSERT INTO operation_transitions
 (operation_id, transition_key, request_sha256, expected_revision, resulting_revision, target_status, observed_state)
 SELECT id, 'step-'||step, sha256(convert_to(id||step,'UTF8')), step-1, step,
 CASE step WHEN 1 THEN 'running' ELSE 'succeeded' END,
 CASE WHEN step=2 THEN observed_state END
 FROM operations CROSS JOIN generate_series(1,2) AS step`)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(t.Context(), `INSERT INTO outbox_events
 (id, operation_id, event_type, operation_revision, payload, delivered_at)
 SELECT md5(id||step),id, CASE step WHEN 0 THEN 'operation.requested' ELSE 'operation.transitioned' END,step,
 jsonb_build_object('operation_id',id,'revision',step,'status',
 CASE step WHEN 0 THEN 'pending' WHEN 1 THEN 'running' ELSE 'succeeded' END),clock_timestamp()
 FROM operations CROSS JOIN generate_series(0,2) AS step`)
	if err != nil {
		t.Fatal(err)
	}
}

// Independently join the recovered data in addition to the restore's table digests.
// The unique revision constraints permit only one matching row per step.
func checkRecoveryHistory(t *testing.T, db *sql.DB, expected int) {
	t.Helper()
	var operations, transitions, events, matched int
	err := db.QueryRowContext(t.Context(), `SELECT
 (SELECT count(*) FROM operations), (SELECT count(*) FROM operation_transitions),
 (SELECT count(*) FROM outbox_events), count(*)
 FROM operations o JOIN projects p ON o.project_id=p.id
 JOIN outbox_events e ON e.operation_id=o.id
 LEFT JOIN operation_transitions r ON r.operation_id=o.id AND r.resulting_revision=e.operation_revision
 WHERE o.status='succeeded' AND o.revision=2 AND e.delivered_at IS NOT NULL
 AND e.payload->>'operation_id'=o.id AND (e.payload->>'revision')::int=e.operation_revision
 AND e.payload->>'status'=CASE e.operation_revision WHEN 0 THEN 'pending' WHEN 1 THEN 'running' WHEN 2 THEN 'succeeded' END
 AND (e.operation_revision=0 OR r.target_status=e.payload->>'status')
 AND (e.operation_revision<>2 OR r.observed_state=o.observed_state)`).Scan(&operations, &transitions, &events, &matched)
	if err != nil || operations != expected || transitions != 2*expected || events != 3*expected || matched != events {
		t.Fatal("operation history inventory", operations, transitions, events, matched, err)
	}
	t.Logf("matched operations=%d transitions=%d delivered_events=%d", operations, transitions, matched)
}
