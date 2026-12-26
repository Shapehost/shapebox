package cprecovery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A successful copy command cannot vouch for the local bytes it leaves behind.
func TestScheduledHookPayloadChange(t *testing.T) {
	server, admin, _ := scheduleSource(t)
	secrets, root := privateDir(t), privateDir(t)
	key, verify := filepath.Join(secrets, "key"), filepath.Join(secrets, "verify.url")
	writeSecret(t, verify, []byte(os.Getenv("SHAPEBOX_TEST_DATABASE_URL")+"\n"))
	if err := GenerateWrappingKey(key); err != nil {
		t.Fatal(err)
	}
	cfg := ScheduleConfig{
		Version: 1, ServerConfig: server, BackupRoot: root, PostgresBin: os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN"),
		VerifyDatabaseURLFile: verify, EncryptionKeyFile: key, Timeout: "5m",
		Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30},
	}
	before := scratchDatabases(t, admin)
	now := time.Now().UTC().Add(24 * time.Hour)
	job := ScheduleRun{Config: cfg, Now: func() time.Time { return now }}
	prior, err := job.Run(t.Context())
	if err != nil || !prior.Success || !prior.Encrypted || prior.Retention.NewestVerified != prior.Backup {
		t.Fatal("initial sealed recovery point", err, prior.FailedStage)
	}

	// Overwrite the opening brace of the sealed JSON header in place.
	// Keep the inode, length, permissions and modification time intact.
	hook := damagingCopyHook(t, secrets)
	now = now.Add(24 * time.Hour)
	job.Config.Offsite = &OffsiteHook{Command: hook, Timeout: "1m"}
	failed, err := job.Run(t.Context())
	if err == nil || failed.Success || failed.FailedStage != "record" || failed.Offsite.Result != "succeeded" {
		t.Fatal("expected a local integrity failure after successful hook", err, failed.FailedStage, failed.Offsite)
	}
	if !inspectEntry(filepath.Join(root, failed.Backup)).Foreign || failed.Retention.Refused == 0 {
		t.Fatal("subsequent inventory can trust damaged backup")
	}
	if failed.Retention.Verified != 1 || failed.Retention.NewestVerified != prior.Backup || len(failed.Retention.Deleted) != 0 {
		t.Fatal("damaged backup displaced prior recovery point", failed.Retention)
	}
	raw, err := os.ReadFile(filepath.Join(root, statusFile))
	var saved ScheduleStatus
	if err != nil || json.Unmarshal(raw, &saved) != nil || saved.Backup != failed.Backup || saved.Success ||
		saved.FailedStage != "record" || saved.Retention.NewestVerified != prior.Backup {
		t.Fatal("missing failed status for damaged backup", err)
	}
	dir := filepath.Join(root, prior.Backup)
	if !inspectEntry(dir).Verified {
		t.Fatal("prior verification record lost")
	}
	got, err := OpenSealed(filepath.Join(dir, sealedFile), key, prior.ManifestSHA256, filepath.Join(privateDir(t), "unsealed"))
	if err != nil || got != prior.ManifestSHA256 || scratchDatabases(t, admin) != before {
		t.Fatal("prior sealed recovery point could not be reopened or scratch database leaked", err)
	}
}

func damagingCopyHook(t *testing.T, secrets string) string {
	t.Helper()
	hook := filepath.Join(secrets, "copy")
	const script = `#!/bin/sh
set -eu
umask 077
cd "${0%/*}"
touch -r "$SHAPEBOX_BACKUP_SEALED" stamp
printf X | dd of="$SHAPEBOX_BACKUP_SEALED" bs=1 count=1 conv=notrunc 2>/dev/null
touch -r stamp "$SHAPEBOX_BACKUP_SEALED"
`
	if err := os.WriteFile(hook, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return hook
}
