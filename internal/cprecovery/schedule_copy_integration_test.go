package cprecovery

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

// Exercise the actual hook and restore contract on private local storage.
// A second directory on this machine does not establish off-site durability.
func TestScheduledCopyAfterLocalRetention(t *testing.T) {
	server, admin, _ := scheduleSource(t)
	secrets, root, destination := privateDir(t), privateDir(t), privateDir(t)
	key, verify := filepath.Join(secrets, "key"), filepath.Join(secrets, "verify.url")
	writeSecret(t, verify, []byte(os.Getenv("SHAPEBOX_TEST_DATABASE_URL")+"\n"))
	if err := GenerateWrappingKey(key); err != nil {
		t.Fatal(err)
	}
	cfg := ScheduleConfig{Version: 1, ServerConfig: server, BackupRoot: root, PostgresBin: os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN"), VerifyDatabaseURLFile: verify,
		EncryptionKeyFile: key, Offsite: scheduledCopyHook(t, destination), Timeout: "10m", Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30}}
	before := scratchDatabases(t, admin)
	now := time.Now().UTC().Truncate(time.Second)
	run := func() ScheduleStatus {
		t.Helper()
		now = now.Add(24 * time.Hour)
		status, err := (ScheduleRun{Config: cfg, Now: func() time.Time { return now }}).Run(t.Context())
		if err != nil || !status.Success || !status.Encrypted || status.Offsite.LastSuccessAt == nil || scratchDatabases(t, admin) != before {
			t.Fatal("scheduled backup", err, status.FailedStage, status.Offsite)
		}
		// The drill measures the full local run, including verification
		// after both successful and interrupted copies.
		var stages []string
		for _, stage := range status.Stages {
			stages = append(stages, stage.Name)
		}
		if !slices.Equal(stages, []string{"configuration", "backup", "verify_files", "verify_restore", "seal", "record", "offsite", "recheck_seal", "retention"}) {
			t.Fatalf("unexpected schedule stages for %s: %v", status.Offsite.Result, stages)
		}
		return status
	}
	first := run()
	if first.Offsite.Result != "succeeded" || !first.Offsite.LastSuccessAt.Equal(now) {
		t.Fatal(first.Offsite)
	}
	writeSecret(t, filepath.Join(destination, "interrupt"), []byte("stop"))
	second := run()
	if second.Offsite.Result != "failed" || second.Offsite.ExitCode != 14 || !second.Offsite.LastSuccessAt.Equal(*first.Offsite.LastSuccessAt) {
		t.Fatal("failed copy changed last success", second.Offsite)
	}
	if _, err := os.Stat(filepath.Join(root, first.Backup)); !os.IsNotExist(err) {
		t.Fatal("first entry was not pruned")
	}
	copyDir := filepath.Join(destination, first.Backup)
	files, err := entryListing(copyDir)
	if err != nil || len(files) != 2 {
		t.Fatal("unexpected copied files", err)
	}
	record, verified, foreign := readRecord(copyDir, first.Backup, files)
	if !verified || foreign || record.ManifestSHA256 != first.ManifestSHA256 {
		t.Fatal("copied verification record mismatch")
	}
	partial := filepath.Join(destination, second.Backup)
	if _, err := os.Stat(filepath.Join(partial, recordFile)); !os.IsNotExist(err) {
		t.Fatal("partial copy has verification record")
	}
	if _, err = OpenSealed(filepath.Join(partial, sealedFile), key, second.ManifestSHA256, filepath.Join(privateDir(t), "partial")); err == nil {
		t.Fatal("accepted interrupted copy")
	}
	unsealed := filepath.Join(privateDir(t), "restored")
	got, err := OpenSealed(filepath.Join(copyDir, sealedFile), key, first.ManifestSHA256, unsealed)
	if err != nil || got != first.ManifestSHA256 {
		t.Fatal("unsealing original copy", err)
	}
	rc, err := VerifyRestore(context.Background(), RestoreCheckOptions{Backup: unsealed, DatabaseURLFile: verify, PostgresBin: cfg.PostgresBin})
	if err != nil || !rc.Dropped || rc.Tables < 70 || rc.Rows < 4 || scratchDatabases(t, admin) != before {
		t.Fatal("copied restore", err, rc)
	}
	t.Logf("verified %d tables and %d rows from the retained copy after local pruning", rc.Tables, rc.Rows)
}

func scheduledCopyHook(t *testing.T, destination string) *OffsiteHook {
	t.Helper()
	hook := filepath.Join(destination, "copy")
	const script = `#!/bin/sh
set -eu
umask 077
cd "${0%/*}"
test "$#" = 1 && test "$1" = "$SHAPEBOX_BACKUP_ENTRY" || exit 13
mkdir "$SHAPEBOX_BACKUP_NAME"
cd "$SHAPEBOX_BACKUP_NAME"
if test -f ../interrupt; then
    head -c 100 "$SHAPEBOX_BACKUP_SEALED" > backup.sealed
    exit 14
fi
cp "$SHAPEBOX_BACKUP_SEALED" backup.sealed
cp "$SHAPEBOX_BACKUP_RECORD" verification.json
`
	if err := os.WriteFile(hook, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	return &OffsiteHook{Command: hook, Timeout: "1m"}
}
