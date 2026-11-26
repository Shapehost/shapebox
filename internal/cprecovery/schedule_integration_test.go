package cprecovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/config"
	"github.com/ccycv/agents-cloud/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// scheduleSource migrates a fresh schema on the test server, seeds a few
// rows and writes a loadable installation configuration for it.
func scheduleSource(t *testing.T) (string, *sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")
	if dsn == "" || os.Getenv("AGENTS_CLOUD_TEST_POSTGRES_BIN") == "" {
		t.Skip("disposable PostgreSQL and its client tools (AGENTS_CLOUD_TEST_POSTGRES_BIN) required")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal("invalid test database URL")
	}
	admin := stdlib.OpenDB(*cfg.Copy())
	t.Cleanup(func() { admin.Close() })
	var random [8]byte
	rand.Read(random[:])
	schema := "backup_sched_" + hex.EncodeToString(random[:])
	ctx := context.Background()
	if _, err = admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE") })
	cfg.RuntimeParams["search_path"] = schema
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { db.Close() })
	if err = migrations.Apply(ctx, db); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO auth_users(id,email,password_hash,platform_admin) VALUES('admin','admin@example.test','unused',true),('operator','operator@example.test','unused',false)`,
		`INSERT INTO projects(id,name) VALUES('project','Project'),('other','Other')`,
	} {
		if _, err = db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	dir := privateDir(t)
	inst := installation(t, dir, "https://cp.backup.test")
	u, _ := url.Parse(dsn)
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	writeSecret(t, inst.DatabaseURLFile, []byte(u.String()+"\n"))
	raw, _ := json.Marshal(inst)
	serverConfig := filepath.Join(dir, "server.json")
	writeSecret(t, serverConfig, raw)
	if _, err = config.Load(serverConfig); err != nil {
		t.Fatal("test server configuration does not load", err)
	}
	return serverConfig, admin, schema
}

func scratchDatabases(t *testing.T, admin *sql.DB) int {
	t.Helper()
	var n int
	if err := admin.QueryRow(`SELECT count(*) FROM pg_database WHERE datname LIKE 'ac\_backup\_verify\_%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestScheduledBackupCycle runs the scheduled job against a real PostgreSQL
// server: a plaintext run, a sealed run a day later that retention reduces
// to one entry, unsealing and re-verifying that entry, a restore check that
// detects a manifest/inventory mismatch, and a failed run that keeps the
// verified backup and reports failure in the status and textfile.
func TestScheduledBackupCycle(t *testing.T) {
	serverConfig, admin, schema := scheduleSource(t)
	pgBin := os.Getenv("AGENTS_CLOUD_TEST_POSTGRES_BIN")
	secrets := privateDir(t)
	verifyURL := filepath.Join(secrets, "verify.url")
	writeSecret(t, verifyURL, []byte(os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")+"\n"))
	key := filepath.Join(secrets, "backup.key")
	if err := GenerateWrappingKey(key); err != nil {
		t.Fatal(err)
	}
	root, metricsDir := privateDir(t), privateDir(t)
	textfile := filepath.Join(metricsDir, "agents_cloud_backup.prom")
	sc := ScheduleConfig{Version: 1, ServerConfig: serverConfig, BackupRoot: root, PostgresBin: pgBin, VerifyDatabaseURLFile: verifyURL,
		MetricsTextfile: textfile, Timeout: "10m", Retention: RetentionPolicy{Daily: 1, Weekly: 0, MaxTotalBytes: 1 << 30}}
	before := scratchDatabases(t, admin)
	clock := time.Now().UTC().Truncate(time.Second)
	var log bytes.Buffer
	run := func(c ScheduleConfig) (ScheduleStatus, error) {
		clock = clock.Add(24 * time.Hour)
		return ScheduleRun{Config: c, Log: &log, Now: func() time.Time { return clock }}.Run(context.Background())
	}

	// 1. Plaintext run.
	st1, err := run(sc)
	if err != nil || !st1.Success || st1.RestoreCheck == nil || !st1.RestoreCheck.Dropped || st1.RestoreCheck.Tables < 70 || st1.RestoreCheck.Rows < 4 {
		t.Fatalf("plaintext run: %v %+v", err, st1)
	}
	t.Logf("plaintext run stages %+v restore %+v", st1.Stages, *st1.RestoreCheck)
	if scratchDatabases(t, admin) != before {
		t.Fatal("scratch database left behind")
	}
	if _, err = VerifyBackup(filepath.Join(root, st1.Backup)); err != nil {
		t.Fatal("plaintext entry does not verify", err)
	}

	// 2. A tampered inventory that still matches a re-written manifest seals
	// fine but must fail the restore comparison, and its scratch database
	// must still be removed.
	tampered := filepath.Join(privateDir(t), "tampered")
	if err = createPrivateDir(tampered); err != nil {
		t.Fatal(err)
	}
	v, _ := VerifyBackup(filepath.Join(root, st1.Backup))
	for _, name := range []string{dumpFile, artifactsFile} {
		raw, _ := os.ReadFile(filepath.Join(root, st1.Backup, name))
		writeSecret(t, filepath.Join(tampered, name), raw)
	}
	inv := v.Inventory
	inv.Tables = append([]TableDigest(nil), inv.Tables...)
	inv.Tables[0].Rows++
	if err = createPrivateJSON(filepath.Join(tampered, inventoryFile), inv); err != nil {
		t.Fatal(err)
	}
	m := v.Manifest
	sum, n, _ := hashProtected(filepath.Join(tampered, inventoryFile))
	m.Files = map[string]FileDigest{dumpFile: v.Manifest.Files[dumpFile], artifactsFile: v.Manifest.Files[artifactsFile], inventoryFile: {sum, n}}
	if err = createPrivateJSON(filepath.Join(tampered, manifestFile), m); err != nil {
		t.Fatal(err)
	}
	rc, err := VerifyRestore(context.Background(), RestoreCheckOptions{Backup: tampered, DatabaseURLFile: verifyURL, PostgresBin: pgBin})
	if err == nil || !strings.Contains(err.Error(), "differs from the backup") || !rc.Dropped {
		t.Fatal("tampered inventory passed the restore check", err, rc)
	}
	if scratchDatabases(t, admin) != before {
		t.Fatal("scratch database left behind after a failed check")
	}

	// 3. Sealed run a day later: retention (daily 1) removes the first entry.
	sealed := sc
	sealed.EncryptionKeyFile = key
	st2, err := run(sealed)
	if err != nil || !st2.Success || !st2.Encrypted {
		t.Fatalf("sealed run: %v %+v", err, st2)
	}
	if len(st2.Retention.Deleted) != 1 || st2.Retention.Deleted[0].Name != st1.Backup || st2.Retention.Verified != 1 || st2.Retention.NewestVerified != st2.Backup {
		t.Fatalf("retention after sealed run %+v", st2.Retention)
	}
	if !strings.Contains(log.String(), `"event":"backup_deleted"`) || !strings.Contains(log.String(), st1.Backup) {
		t.Fatal("deletion not logged", log.String())
	}
	files, _ := os.ReadDir(filepath.Join(root, st2.Backup))
	var listed []string
	for _, f := range files {
		listed = append(listed, f.Name())
	}
	if strings.Join(listed, ",") != sealedFile+","+recordFile {
		t.Fatal("sealed entry holds", listed)
	}
	sealedPath := filepath.Join(root, st2.Backup, sealedFile)
	if raw, _ := os.ReadFile(sealedPath); bytes.Contains(raw, []byte("PGDMP")) || bytes.Contains(raw, []byte(schema)) {
		t.Fatal("sealed backup holds plaintext")
	}
	unsealed := filepath.Join(privateDir(t), "unsealed")
	manifestSHA, err := OpenSealed(sealedPath, key, "", unsealed)
	if err != nil || manifestSHA != st2.ManifestSHA256 {
		t.Fatal("unseal", err)
	}
	if rc, err = VerifyRestore(context.Background(), RestoreCheckOptions{Backup: unsealed, DatabaseURLFile: verifyURL, PostgresBin: pgBin}); err != nil || !rc.Dropped {
		t.Fatal("unsealed backup does not restore", err)
	}

	// 4. A failing run (the scratch URL names a database that does not
	// exist): the verified entry stays, the failed attempt is kept for
	// diagnosis, and status and textfile report the failure.
	broken := sealed
	bad, _ := url.Parse(os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL"))
	bad.Path = "/absent_" + hex.EncodeToString([]byte("db"))
	badURL := filepath.Join(secrets, "bad.url")
	writeSecret(t, badURL, []byte(bad.String()))
	broken.VerifyDatabaseURLFile = badURL
	st3, err := run(broken)
	if err == nil || st3.Success || st3.FailedStage != "verify_restore" {
		t.Fatalf("broken run: %v %+v", err, st3)
	}
	if st3.Retention.Verified != 1 || st3.Retention.Incomplete != 1 || st3.Retention.NewestVerified != st2.Backup || len(st3.Retention.Deleted) != 0 {
		t.Fatalf("retention after failed run %+v", st3.Retention)
	}
	prom, _ := os.ReadFile(textfile)
	for _, want := range []string{"agents_cloud_backup_last_run_success 0\n", "agents_cloud_backup_verified_backups 1\n", "agents_cloud_backup_incomplete_backups 1\n"} {
		if !bytes.Contains(prom, []byte(want)) {
			t.Fatal("textfile lacks", want, string(prom))
		}
	}

	// 5. The next good run supersedes the failed attempt.
	st4, err := run(sealed)
	if err != nil || !st4.Success {
		t.Fatalf("recovery run: %v %+v", err, st4)
	}
	reasons := map[string]string{}
	for _, d := range st4.Retention.Deleted {
		reasons[d.Name] = d.Reason
	}
	if reasons[st3.Backup] != "superseded_incomplete" || reasons[st2.Backup] != "retention" || st4.Retention.Verified != 1 || st4.Retention.Incomplete != 0 {
		t.Fatalf("retention after recovery run %+v", st4.Retention)
	}
	if scratchDatabases(t, admin) != before {
		t.Fatal("scratch database left behind")
	}
}
