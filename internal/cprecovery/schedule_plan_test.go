package cprecovery

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Parse the exact offline lab example, but never run its installation paths.
func labSchedule(t *testing.T) ScheduleConfig {
	t.Helper()
	raw, err := os.ReadFile("../../scripts/lab/testdata/release_n_backup_schedule.json")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(privateDir(t), "backup.json")
	writeSecret(t, path, raw)
	cfg, err := LoadSchedule(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.EncryptionKeyFile == "" || cfg.MetricsTextfile == "" || cfg.Offsite != nil || cfg.CustodyIdentityFile != "" || cfg.Retention.Daily != 2 || cfg.Retention.Weekly != 0 || cfg.Retention.MaxTotalBytes != 2<<30 {
		t.Fatal("unexpected lab schedule")
	}
	return cfg
}

func TestLabScheduleSnapshotDates(t *testing.T) {
	policy := labSchedule(t).Retention
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name   string
		gap    time.Duration
		extra  int64
		reason string
	}{
		{"same UTC date", time.Hour, 0, "retention"},
		{"two UTC dates", 24 * time.Hour, 0, ""},
		{"two dates over cap", 24 * time.Hour, 1, "size_bound"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Entry names intentionally differ by one calendar day in every case.
			old := backupEntry{Name: "cp-20261215T120000Z", Verified: true, Record: BackupRecord{SnapshotAt: now.Add(-tc.gap)}, Bytes: 1 << 30}
			latest := backupEntry{Name: "cp-20261216T120000Z", Verified: true, Record: BackupRecord{SnapshotAt: now}, Bytes: 1<<30 + tc.extra}
			actions, status := planPrune([]backupEntry{old, latest}, policy, true, latest.Name, now)
			if status.NewestVerified != latest.Name || status.Verified != 2 || status.OverBound {
				t.Fatal("unexpected retention result", status)
			}
			if tc.reason == "" {
				if len(actions) != 0 {
					t.Fatal("expected both dates retained")
				}
			} else if len(actions) != 1 || actions[0].entry.Name != old.Name || actions[0].reason != tc.reason {
				t.Fatal("unexpected removal plan", actions)
			}
		})
	}
}

// Vary the scheduler clock without changing PostgreSQL's snapshot clock.
// The second run must use actual database dates to select what survives.
func TestLabScheduleAcrossSchedulerDates(t *testing.T) {
	s := testServer(t)
	cfg := labSchedule(t)
	cfg.ServerConfig = publicSource(t, s)
	cfg.BackupRoot = privateDir(t)
	cfg.PostgresBin = os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN")
	cfg.MetricsTextfile = filepath.Join(privateDir(t), "backup.prom")
	cfg.EncryptionKeyFile = filepath.Join(privateDir(t), "backup.key")
	if err := GenerateWrappingKey(cfg.EncryptionKeyFile); err != nil {
		t.Fatal(err)
	}
	role, password := s.role(managedVerifyRole)
	cfg.VerifyDatabaseURLFile = filepath.Join(privateDir(t), "verify.url")
	writeSecret(t, cfg.VerifyDatabaseURLFile, []byte(s.url("postgres", role, password, "")+"\n"))
	before := scratchDatabases(t, s.admin)
	clock := time.Now().UTC()
	run := func() ScheduleStatus {
		t.Helper()
		st, err := (ScheduleRun{Config: cfg, Now: func() time.Time { return clock }}).Run(t.Context())
		if err != nil || !st.Success || !st.Encrypted || st.SnapshotAt == nil || st.RestoreCheck == nil || !st.RestoreCheck.Dropped || scratchDatabases(t, s.admin) != before {
			t.Fatal("schedule failed", st.FailedStage, err)
		}
		if info, err := os.Stat(cfg.MetricsTextfile); err != nil || info.Size() == 0 {
			t.Fatal("missing metrics", err)
		}
		return st
	}
	first := run()
	clock = clock.Add(24 * time.Hour)
	second := run()
	same := first.SnapshotAt.UTC().Format(time.DateOnly) == second.SnapshotAt.UTC().Format(time.DateOnly)
	entries, err := scanEntries(cfg.BackupRoot)
	if err != nil || len(entries) == 0 || !first.SnapshotAt.Before(*second.SnapshotAt) {
		t.Fatal("snapshot inventory", err)
	}
	want := map[string]string{second.Backup: second.ManifestSHA256}
	if !same {
		want[first.Backup] = first.ManifestSHA256
	}
	for _, entry := range entries {
		if !entry.Verified || entry.Record.ManifestSHA256 != want[entry.Name] {
			t.Fatal("unexpected retained entry")
		}
		delete(want, entry.Name)
	}
	if len(want) != 0 {
		t.Fatal("missing recovery point")
	}
	t.Logf("two scheduler dates, same database UTC date=%t, retained=%d", same, len(entries))
}
