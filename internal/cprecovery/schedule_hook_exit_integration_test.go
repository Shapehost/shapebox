package cprecovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

const hookExitCode = 83

type exitAfterCopy struct{}

func (exitAfterCopy) Write(p []byte) (int, error) {
	var line struct {
		Event string `json:"event"`
	}
	if json.Unmarshal(p, &line) == nil && line.Event == "offsite_succeeded" {
		// The hook returned, but the scheduler hasn't rechecked the local
		// seal, run retention or published its final status.
		os.Exit(hookExitCode)
	}
	return len(p), nil
}

func TestScheduledHookProcessExit(t *testing.T) {
	const child = "SHAPEBOX_TEST_EXIT_AFTER_COPY"
	if os.Getenv(child) == "1" {
		var cfg ScheduleConfig
		if err := json.NewDecoder(os.Stdin).Decode(&cfg); err != nil {
			t.Fatal(err)
		}
		st, err := (ScheduleRun{Config: cfg, Log: exitAfterCopy{}}).Run(t.Context())
		t.Fatal("scheduler did not reach hook exit", st.FailedStage, err)
	}

	server, admin, _ := scheduleSource(t)
	root, secrets := privateDir(t), privateDir(t)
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
	// Give the first entry a distinct name even on subsecond runs.
	earlier := time.Now().Add(-time.Minute)
	prior, err := (ScheduleRun{Config: cfg, Now: func() time.Time { return earlier }}).Run(t.Context())
	if err != nil || !prior.Success || !prior.Encrypted || prior.Retention.NewestVerified != prior.Backup {
		t.Fatal("initial sealed recovery point", prior.FailedStage, err)
	}

	hook := damagingCopyHook(t, secrets)
	cfg.Offsite = &OffsiteHook{Command: hook, Timeout: "1m"}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestScheduledHookProcessExit$")
	cmd.Env = append(os.Environ(), child+"=1")
	cmd.Stdin = bytes.NewReader(raw)
	var exit *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() != hookExitCode {
		t.Fatal("unexpected scheduler exit", err)
	}
	lock, err := lockRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	entries, err := scanEntries(root)
	if err != nil || len(entries) != 2 || entries[0].Name != prior.Backup || !entries[0].Verified ||
		!entries[1].Foreign || entries[1].Verified {
		t.Fatal("unexpected inventory after interrupted hook", err)
	}
	damaged := entries[1].Path
	var record BackupRecord
	raw, err = os.ReadFile(filepath.Join(damaged, recordFile))
	if err != nil || json.Unmarshal(raw, &record) != nil || !record.validForRetention(entries[1].Name) {
		t.Fatal("expected a complete verification record", err)
	}
	want := record.Files[sealedFile]
	sum, n, err := hashProtectedContext(t.Context(), filepath.Join(damaged, sealedFile))
	if err != nil || n != want.Bytes || sum == want.SHA256 {
		t.Fatal("expected same-size seal damage", err)
	}
	actions, st := planPrune(entries, cfg.Retention, true, "", time.Now())
	if len(actions) != 0 || st.Verified != 1 || st.Foreign != 1 || st.NewestVerified != prior.Backup {
		t.Fatal("interrupted backup displaced prior recovery point", st)
	}
	got, err := OpenSealed(filepath.Join(entries[0].Path, sealedFile), key, prior.ManifestSHA256, filepath.Join(privateDir(t), "unsealed"))
	if err != nil || got != prior.ManifestSHA256 || scratchDatabases(t, admin) != before {
		t.Fatal("prior seal could not be reopened or scratch database leaked", err)
	}
}
