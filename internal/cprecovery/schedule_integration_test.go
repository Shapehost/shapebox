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

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/migrations"
)

// scheduleSource migrates a fresh schema on the test server, seeds a few
// rows and writes a loadable installation configuration for it.
func scheduleSource(t *testing.T) (string, *sql.DB, string) {
	t.Helper()
	dsn := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if dsn == "" || os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN") == "" {
		t.Skip("disposable PostgreSQL and its client tools (SHAPEBOX_TEST_POSTGRES_BIN) required")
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
	pgBin := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN")
	secrets := privateDir(t)
	verifyURL := filepath.Join(secrets, "verify.url")
	writeSecret(t, verifyURL, []byte(os.Getenv("SHAPEBOX_TEST_DATABASE_URL")+"\n"))
	key := filepath.Join(secrets, "backup.key")
	if err := GenerateWrappingKey(key); err != nil {
		t.Fatal(err)
	}
	root, metricsDir := privateDir(t), privateDir(t)
	textfile := filepath.Join(metricsDir, "shapebox_backup.prom")
	sc := ScheduleConfig{Version: 1, ServerConfig: serverConfig, BackupRoot: root, PostgresBin: pgBin, VerifyDatabaseURLFile: verifyURL,
		MetricsTextfile: textfile, Timeout: "10m", Retention: RetentionPolicy{Daily: 1, Weekly: 0, MaxTotalBytes: 1 << 30}}
	before := scratchDatabases(t, admin)
	clock := time.Now().UTC().Truncate(time.Second)
	var log bytes.Buffer
	run := func(c ScheduleConfig) (ScheduleStatus, error) {
		clock = clock.Add(24 * time.Hour)
		return ScheduleRun{Config: c, Log: &log, Now: func() time.Time { return clock }}.Run(context.Background())
	}

	// The maximum is one above the largest consecutive float64 integer.
	if _, err := admin.Exec("CREATE SEQUENCE " + schema + ".backup_probe MAXVALUE 9007199254740993"); err != nil {
		t.Fatal(err)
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
	v, err := VerifyBackup(filepath.Join(root, st1.Backup))
	if err != nil {
		t.Fatal("plaintext entry does not verify", err)
	}

	t.Run("different manifest", func(t *testing.T) {
		// The backup is valid but was not the one pinned for this run.
		other := strings.Repeat("0", 64)
		opts := RestoreCheckOptions{Backup: v.Dir, BackupManifestSHA256: other, DatabaseURLFile: verifyURL, PostgresBin: pgBin}
		if rc, err := VerifyRestore(t.Context(), opts); err == nil || !strings.Contains(err.Error(), "manifest changed") || rc.Database != "" {
			t.Fatal("scratch restore accepted another manifest", err, rc)
		}
		if _, _, err := SealBackup(v.Dir, key, other); err == nil || !strings.Contains(err.Error(), "manifest changed") {
			t.Fatal("seal accepted another manifest", err)
		}
		if _, err := os.Lstat(filepath.Join(v.Dir, sealedFile)); !os.IsNotExist(err) {
			t.Fatal("unexpected output for another manifest", err)
		}
	})

	// 2. File digests match each altered inventory. Only restoring the
	// original dump can reveal the mismatch. Check scratch cleanup for both.
	checkMismatch := func(t *testing.T, inv Inventory, reason string) {
		t.Helper()
		tampered := filepath.Join(privateDir(t), "tampered")
		if err := createPrivateDir(tampered); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{dumpFile, artifactsFile} {
			raw, err := os.ReadFile(filepath.Join(root, st1.Backup, name))
			if err != nil {
				t.Fatal(err)
			}
			writeSecret(t, filepath.Join(tampered, name), raw)
		}
		if err := createPrivateJSON(filepath.Join(tampered, inventoryFile), inv); err != nil {
			t.Fatal(err)
		}
		m := v.Manifest
		// Keep the tampered inventory internally consistent so only a real restore detects it.
		var ok bool
		if m.Inventory, ok = inv.summary(); !ok {
			t.Fatal("invalid fixture inventory")
		}
		sum, n, err := hashProtected(filepath.Join(tampered, inventoryFile))
		if err != nil {
			t.Fatal(err)
		}
		m.Files = map[string]FileDigest{dumpFile: v.Manifest.Files[dumpFile], artifactsFile: v.Manifest.Files[artifactsFile], inventoryFile: {sum, n}}
		if err := createPrivateJSON(filepath.Join(tampered, manifestFile), m); err != nil {
			t.Fatal(err)
		}
		rc, err := VerifyRestore(context.Background(), RestoreCheckOptions{Backup: tampered, DatabaseURLFile: verifyURL, PostgresBin: pgBin})
		if err == nil || !strings.Contains(err.Error(), reason) || !rc.Dropped {
			t.Fatal("expected inventory refusal and scratch cleanup", err, rc)
		}
		if scratchDatabases(t, admin) != before {
			t.Fatal("scratch database left behind after a failed check")
		}
	}
	t.Run("changed table count", func(t *testing.T) {
		inv := v.Inventory
		inv.Tables = append([]TableDigest(nil), inv.Tables...)
		inv.Tables[0].Rows++
		checkMismatch(t, inv, "differs from the backup")
	})
	t.Run("sequence maximum off by one", func(t *testing.T) {
		inv := v.Inventory
		inv.Catalog = bytes.Replace(inv.Catalog, []byte("9007199254740993"), []byte("9007199254740992"), 1)
		checkMismatch(t, inv, "catalog definitions differ")
	})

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
	if rc, err := VerifyRestore(context.Background(), RestoreCheckOptions{Backup: unsealed, DatabaseURLFile: verifyURL, PostgresBin: pgBin}); err != nil || !rc.Dropped {
		t.Fatal("unsealed backup does not restore", err)
	}

	// The normal verification passes. Change one byte without changing
	// length at the clock read just before verification record publication.
	for _, name := range []string{"changed dump", "changed sealed payload", "canceled publication"} {
		t.Run(name, func(t *testing.T) {
			cfg := sc
			cfg.BackupRoot = privateDir(t)
			cfg.MetricsTextfile = ""
			prior, err := run(cfg)
			if err != nil || !prior.Success {
				t.Fatal("initial verified backup", err)
			}
			payload := dumpFile
			if name == "changed sealed payload" {
				payload = sealedFile
				cfg.EncryptionKeyFile = key
				cfg.Offsite = &OffsiteHook{Command: filepath.Join(secrets, "unused")}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			clock = clock.Add(24 * time.Hour)
			entry := filepath.Join(cfg.BackupRoot, "cp-"+clock.Format("20060102T150405Z"))
			calls := 0
			job := ScheduleRun{Config: cfg, Now: func() time.Time {
				calls++
				if calls == 2 {
					if name == "canceled publication" {
						cancel()
						return clock
					}
					f, err := os.OpenFile(filepath.Join(entry, payload), os.O_RDWR, 0)
					if err != nil {
						t.Fatal(err)
					}
					defer f.Close()
					var b [1]byte
					if _, err := f.ReadAt(b[:], 0); err != nil {
						t.Fatal(err)
					}
					b[0] ^= 1
					if _, err := f.WriteAt(b[:], 0); err != nil {
						t.Fatal(err)
					}
				}
				return clock
			}}
			st, err := job.Run(ctx)
			if err == nil || st.Success || st.FailedStage != "record" || st.RestoreCheck == nil || !st.RestoreCheck.Dropped ||
				st.Retention.Verified != 1 || st.Retention.NewestVerified != prior.Backup || len(st.Retention.Deleted) != 0 ||
				cfg.Offsite != nil && st.Offsite.Result != "skipped" {
				t.Fatalf("unverified publication: %v %+v", err, st)
			}
			if _, err := os.Lstat(filepath.Join(entry, recordFile)); !os.IsNotExist(err) {
				t.Fatal("failed attempt published verification", err)
			}
			raw, err := os.ReadFile(filepath.Join(cfg.BackupRoot, statusFile))
			var saved ScheduleStatus
			if err != nil || json.Unmarshal(raw, &saved) != nil || saved.Success || saved.Backup != st.Backup || saved.FailedStage != "record" {
				t.Fatal("missing failed status", err)
			}
			if previous, err := VerifyBackup(filepath.Join(cfg.BackupRoot, prior.Backup)); err != nil || previous.ManifestSHA256 != prior.ManifestSHA256 {
				t.Fatal("previous backup lost", err)
			}
		})
	}

	// 3b. A sealed file damaged before its re-read fails the run at "seal"
	// and the plaintext backup stays (in another root, so the steps below
	// see only their own entries).
	sealWritten = func(p string) {
		f, err := os.OpenFile(p, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		fi, _ := f.Stat()
		b := []byte{0}
		f.ReadAt(b, fi.Size()-5)
		b[0] ^= 1
		f.WriteAt(b, fi.Size()-5)
		f.Close()
	}
	damaged := sealed
	damaged.BackupRoot = privateDir(t)
	std, err := run(damaged)
	sealWritten = func(string) {}
	if err == nil || std.Success || std.FailedStage != "seal" {
		t.Fatalf("damaged seal run: %v %+v", err, std)
	}
	for _, name := range []string{manifestFile, inventoryFile, artifactsFile, dumpFile} {
		if _, err = os.Stat(filepath.Join(damaged.BackupRoot, std.Backup, name)); err != nil {
			t.Fatal("plaintext removed after a failed seal check:", name)
		}
	}

	// 4. A failing run (the scratch URL names a database that does not
	// exist): the verified entry stays, the failed attempt is kept for
	// diagnosis, and status and textfile report the failure.
	broken := sealed
	bad, _ := url.Parse(os.Getenv("SHAPEBOX_TEST_DATABASE_URL"))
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
	for _, want := range []string{"shapebox_backup_last_run_success 0\n", "shapebox_backup_verified_backups 1\n", "shapebox_backup_incomplete_backups 1\n"} {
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

// dropScratch drops only the database it is given by name and OID: a wrong
// OID (the name was reused) or another database's name with the recorded
// OID leaves every database in place.
func TestDropScratchRequiresNameAndOID(t *testing.T) {
	_, admin, _ := scheduleSource(t)
	ctx := context.Background()
	var random [8]byte
	rand.Read(random[:])
	name := "ac_backup_verify_" + hex.EncodeToString(random[:])
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+name) })
	var oid, current uint32
	var currentName string
	if err := admin.QueryRowContext(ctx, `SELECT oid FROM pg_database WHERE datname=$1`, name).Scan(&oid); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRowContext(ctx, `SELECT oid, datname FROM pg_database WHERE datname=current_database()`).Scan(&current, &currentName); err != nil {
		t.Fatal(err)
	}
	exists := func(n string) bool {
		var ok bool
		if err := admin.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname=$1)`, n).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if dropScratch(ctx, admin, name, oid+1) == nil || !exists(name) {
		t.Fatal("scratch database dropped under a different OID")
	}
	if dropScratch(ctx, admin, "template1", oid) == nil || !exists("template1") {
		t.Fatal("another database dropped with the scratch OID")
	}
	if dropScratch(ctx, admin, currentName, oid) == nil || !exists(currentName) {
		t.Fatal("maintenance database dropped with the scratch OID")
	}
	// A live session must prevent cleanup. Capture the server condition
	// without exposing its localized message or terminating the client.
	cfg, err := pgx.ParseConfig(os.Getenv("SHAPEBOX_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal("invalid fixture connection")
	}
	cfg.Database = name
	busy := stdlib.OpenDB(*cfg)
	defer busy.Close()
	if busy.PingContext(ctx) != nil {
		t.Fatal("scratch session unavailable")
	}
	refusal := dropScratch(ctx, admin, name, oid)
	if refusal == nil || !strings.Contains(refusal.Error(), "Drop SQLSTATE 55006") || !strings.Contains(refusal.Error(), name) || !exists(name) || busy.PingContext(ctx) != nil {
		t.Fatal("unverified busy database", refusal)
	}
	if err := busy.Close(); err != nil {
		t.Fatal("scratch session close failed")
	}
	// The original name can disappear while the database and restored
	// contents still exist. Never certify cleanup or follow a rename.
	renamed := name + "_renamed"
	if _, err := admin.ExecContext(ctx, "ALTER DATABASE "+name+" RENAME TO "+renamed); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.ExecContext(context.Background(), "DROP DATABASE IF EXISTS "+renamed) })
	if dropScratch(ctx, admin, name, oid) == nil || !exists(renamed) {
		t.Fatal("renamed scratch database was dropped or reported gone")
	}
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	if dropScratch(ctx, admin, name, oid) == nil || !exists(name) || !exists(renamed) {
		t.Fatal("cleanup accepted a reused scratch name")
	}
	if _, err := admin.ExecContext(ctx, "DROP DATABASE "+name); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, "ALTER DATABASE "+renamed+" RENAME TO "+name); err != nil {
		t.Fatal(err)
	}
	if dropScratch(ctx, admin, name, oid) != nil || exists(name) {
		t.Fatal("scratch database not dropped by its own name and OID")
	}
	if dropScratch(ctx, admin, name, oid) != nil {
		t.Fatal("absence of both name and OID should be idempotent")
	}
}

func TestScheduledInterruptedRetention(t *testing.T) {
	server, admin, _ := scheduleSource(t)
	root, secrets := privateDir(t), privateDir(t)
	key, verify := filepath.Join(secrets, "key"), filepath.Join(secrets, "verify.url")
	writeSecret(t, verify, []byte(os.Getenv("SHAPEBOX_TEST_DATABASE_URL")+"\n"))
	if err := GenerateWrappingKey(key); err != nil {
		t.Fatal(err)
	}
	cfg := ScheduleConfig{Version: 1, ServerConfig: server, BackupRoot: root, PostgresBin: os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN"), VerifyDatabaseURLFile: verify,
		EncryptionKeyFile: key, MetricsTextfile: filepath.Join(privateDir(t), "backup.prom"), Timeout: "5m", Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30}}
	before := scratchDatabases(t, admin)
	now := time.Now().UTC().Truncate(time.Second)
	run := func() ScheduleStatus {
		t.Helper()
		now = now.Add(24 * time.Hour)
		st, err := (ScheduleRun{Config: cfg, Now: func() time.Time { return now }}).Run(t.Context())
		if err != nil || !st.Success || !st.Encrypted || scratchDatabases(t, admin) != before {
			t.Fatal("scheduled backup", err, st.FailedStage)
		}
		return st
	}
	first := run()
	removeEntryFile = func(p string) error {
		if p == filepath.Join(root, first.Backup, sealedFile) {
			return os.ErrPermission
		}
		return os.Remove(p)
	}
	defer func() { removeEntryFile = os.Remove }()
	second := run()
	removeEntryFile = os.Remove
	var saved ScheduleStatus
	raw, err := os.ReadFile(filepath.Join(root, statusFile))
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.Backup != second.Backup || saved.Retention.Verified != 1 || saved.Retention.Incomplete != 1 || saved.Retention.Refused != 1 || saved.Retention.NewestVerified != second.Backup {
		t.Fatal("wrong interrupted inventory", err, saved.Retention)
	}
	prom, err := os.ReadFile(cfg.MetricsTextfile)
	if err != nil {
		t.Fatal(err)
	}
	for _, metric := range []string{"shapebox_backup_verified_backups 1", "shapebox_backup_incomplete_backups 1", "shapebox_backup_retention_incomplete 1"} {
		if !strings.Contains(string(prom), metric+"\n") {
			t.Fatal("missing", metric)
		}
	}
	third := run()
	if third.Retention.Refused != 0 || third.Retention.Verified != 1 || third.Retention.Incomplete != 0 || len(third.Retention.Deleted) != 2 || third.Retention.NewestVerified != third.Backup {
		t.Fatal("retry inventory", third.Retention)
	}
}
