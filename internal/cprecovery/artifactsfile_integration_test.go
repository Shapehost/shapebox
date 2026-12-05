package cprecovery

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/config"
)

// TestBackupFailsWhenArtifactsDoNotReadBack damages artifacts.json between
// backup's write and its read-back (OPS-40). A manual backup fails at "seal"
// with ArtifactsReadbackError and writes no manifest.json, so the attempt is
// incomplete; a scheduled run reports the failure at stage "backup" in its
// status file and metrics textfile and keeps no verified backup.
func TestBackupFailsWhenArtifactsDoNotReadBack(t *testing.T) {
	serverConfig, _, _ := scheduleSource(t)
	pgBin := os.Getenv("AGENTS_CLOUD_TEST_POSTGRES_BIN")
	damage := func(p string) {
		if err := os.Truncate(p, 7); err != nil {
			t.Fatal(err)
		}
	}
	artifactsWritten = damage
	t.Cleanup(func() { artifactsWritten = func(string) {} })

	cfg, err := config.Load(serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(privateDir(t), "backup")
	_, err = Backup(context.Background(), BackupOptions{Config: cfg, Output: out, PostgresBin: pgBin, Timeout: 10 * time.Minute})
	var rb *ArtifactsReadbackError
	if !errors.Is(err, ErrRefused) || !errors.As(err, &rb) || !errors.Is(err, ErrArtifactsMalformed) || !strings.Contains(err.Error(), "seal: backup wrote an artifacts.json that verify-backup and restore cannot read back") {
		t.Fatalf("backup with an unreadable artifacts.json: %v", err)
	}
	if _, err = os.Stat(filepath.Join(out, manifestFile)); !os.IsNotExist(err) {
		t.Fatal("manifest.json written for a backup whose artifacts.json does not read back")
	}

	secrets := privateDir(t)
	verifyURL := filepath.Join(secrets, "verify.url")
	writeSecret(t, verifyURL, []byte(os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")+"\n"))
	root, metricsDir := privateDir(t), privateDir(t)
	textfile := filepath.Join(metricsDir, "agents_cloud_backup.prom")
	sc := ScheduleConfig{Version: 1, ServerConfig: serverConfig, BackupRoot: root, PostgresBin: pgBin, VerifyDatabaseURLFile: verifyURL,
		MetricsTextfile: textfile, Timeout: "10m", Retention: RetentionPolicy{Daily: 1, Weekly: 0, MaxTotalBytes: 1 << 30}}
	var log bytes.Buffer
	st, err := ScheduleRun{Config: sc, Log: &log, Now: time.Now}.Run(context.Background())
	if err == nil || st.Success || st.FailedStage != "backup" || !strings.Contains(st.Reason, "cannot read back") || st.Retention.Verified != 0 {
		t.Fatalf("scheduled run: %v %+v", err, st)
	}
	status, err := readProtected(filepath.Join(root, statusFile), 1<<20)
	if err != nil || !bytes.Contains(status, []byte(`"failed_stage": "backup"`)) {
		t.Fatalf("status file does not report the backup failure: %v %s", err, status)
	}
	prom, _ := os.ReadFile(textfile)
	for _, want := range []string{"agents_cloud_backup_last_run_success 0\n", "agents_cloud_backup_verified_backups 0\n"} {
		if !bytes.Contains(prom, []byte(want)) {
			t.Fatal("textfile lacks", want, string(prom))
		}
	}

	// Without the damage the same installation backs up and verifies.
	artifactsWritten = func(string) {}
	good := filepath.Join(privateDir(t), "backup")
	if _, err = Backup(context.Background(), BackupOptions{Config: cfg, Output: good, PostgresBin: pgBin, Timeout: 10 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyBackup(good); err != nil {
		t.Fatal(err)
	}
}

// TestBackupRefusesOversizedArtifactsBeforeDump: a manifest the readers would
// refuse for its size fails backup at artifact_manifest with
// DocumentTooLargeError, before pg_dump writes anything (OPS-40). The bound is
// lowered so the fixture's manifest exceeds it.
func TestBackupRefusesOversizedArtifactsBeforeDump(t *testing.T) {
	serverConfig, _, _ := scheduleSource(t)
	saved := maxArtifactsDocumentBytes
	maxArtifactsDocumentBytes = 8
	t.Cleanup(func() { maxArtifactsDocumentBytes = saved })
	cfg, err := config.Load(serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(privateDir(t), "backup")
	_, err = Backup(context.Background(), BackupOptions{Config: cfg, Output: out, PostgresBin: os.Getenv("AGENTS_CLOUD_TEST_POSTGRES_BIN"), Timeout: 10 * time.Minute})
	var tooLarge *DocumentTooLargeError
	if !errors.Is(err, ErrRefused) || !errors.As(err, &tooLarge) || tooLarge.Limit != 8 || !strings.Contains(err.Error(), "artifact_manifest: artifacts.json is too large") {
		t.Fatalf("backup with an oversized artifact manifest: %v", err)
	}
	for _, name := range []string{dumpFile, inventoryFile, artifactsFile, manifestFile} {
		if _, err = os.Stat(filepath.Join(out, name)); !os.IsNotExist(err) {
			t.Fatalf("%s exists after a refusal before the dump: %v", name, err)
		}
	}
}
