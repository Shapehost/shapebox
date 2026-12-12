package cprecovery

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
)

// TestScheduledBackupKeyIdentityCheck runs the scheduled job against a real
// PostgreSQL server with a custody identity (OPS-05 K6): the identity of the
// installation's own bundle passes; another installation's (the keys were
// rotated or restored fresh since the last export) keeps the verified entry
// but fails the run with a typed reason; a missing identity does the same;
// a takeover restore would refuse exactly the bundle the check reports; and
// a run without the setting keeps the status file free of the check.
func TestScheduledBackupKeyIdentityCheck(t *testing.T) {
	serverConfig, _, _ := scheduleSource(t)
	pgBin := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN")
	secrets := privateDir(t)
	verifyURL := filepath.Join(secrets, "verify.url")
	writeSecret(t, verifyURL, []byte(os.Getenv("SHAPEBOX_TEST_DATABASE_URL")+"\n"))
	cfg, err := config.Load(serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	custody := privateDir(t)
	wrap := filepath.Join(custody, "wrap.key")
	if err = GenerateWrappingKey(wrap); err != nil {
		t.Fatal(err)
	}
	bundle, identity := filepath.Join(custody, "keys.bundle"), filepath.Join(custody, "custody-identity.json")
	if _, err = ExportKeysWithIdentity(cfg, wrap, bundle, identity); err != nil {
		t.Fatal(err)
	}
	otherBundle, otherWrap, otherIdentity, _ := exportWithIdentity(t, privateDir(t), "https://cp.other.test")

	root, metricsDir := privateDir(t), privateDir(t)
	textfile := filepath.Join(metricsDir, "shapebox_backup.prom")
	sc := ScheduleConfig{Version: 1, ServerConfig: serverConfig, BackupRoot: root, PostgresBin: pgBin, VerifyDatabaseURLFile: verifyURL,
		MetricsTextfile: textfile, Timeout: "10m", Retention: RetentionPolicy{Daily: 30, Weekly: 0, MaxTotalBytes: 1 << 30}}
	clock := time.Now().UTC().Truncate(time.Second)
	run := func(custodyFile string) (ScheduleStatus, error) {
		c := sc
		c.CustodyIdentityFile = custodyFile
		clock = clock.Add(24 * time.Hour)
		return ScheduleRun{Config: c, Now: func() time.Time { return clock }}.Run(context.Background())
	}
	gauges := func(t *testing.T, configured, unexported string) {
		t.Helper()
		prom, _ := os.ReadFile(textfile)
		for _, want := range []string{"shapebox_backup_last_run_success 1\n", "shapebox_backup_key_identity_check_configured " + configured + "\n", "shapebox_backup_key_identity_unexported " + unexported + "\n"} {
			if !bytes.Contains(prom, []byte(want)) {
				t.Fatalf("textfile lacks %q:\n%s", want, prom)
			}
		}
	}
	statusKeyIdentity := func(t *testing.T) (map[string]any, bool) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(root, statusFile))
		if err != nil {
			t.Fatal(err)
		}
		var st map[string]any
		if err = json.Unmarshal(raw, &st); err != nil {
			t.Fatal(err)
		}
		ki, ok := st["key_identity"].(map[string]any)
		return ki, ok
	}
	verified := func(t *testing.T, st ScheduleStatus) KeyIdentity {
		t.Helper()
		v, err := VerifyBackup(filepath.Join(root, st.Backup))
		if err != nil {
			t.Fatal("entry does not verify", err)
		}
		if _, err = os.Stat(filepath.Join(root, st.Backup, recordFile)); err != nil {
			t.Fatal("entry has no verification record", err)
		}
		return v.Manifest.Keys
	}

	t.Run("own bundle", func(t *testing.T) {
		st, err := run(identity)
		if err != nil || !st.Success || st.KeyIdentity == nil || st.KeyIdentity.Result != KeyIdentityExported || st.KeyIdentity.Reason != "" {
			t.Fatalf("run: %v %+v %+v", err, st, st.KeyIdentity)
		}
		ci, _ := LoadCustodyIdentity(identity)
		if st.KeyIdentity.BundleSHA256 != ci.BundleSHA256 || !st.KeyIdentity.BundleCreatedAt.Equal(ci.BundleCreatedAt) {
			t.Fatalf("status does not name the bundle: %+v", st.KeyIdentity)
		}
		var staged bool
		for _, s := range st.Stages {
			staged = staged || s.Name == "key_identity"
		}
		if !staged {
			t.Fatalf("no key_identity stage in %+v", st.Stages)
		}
		gauges(t, "1", "0")
		if ki, ok := statusKeyIdentity(t); !ok || ki["result"] != "exported" {
			t.Fatalf("status.json key_identity %v", ki)
		}
		if _, _, err = openKeyBundle(bundle, wrap, verified(t, st)); err != nil {
			t.Fatal("a takeover of this entry would refuse the bundle the check accepted", err)
		}
	})

	t.Run("another installation's bundle", func(t *testing.T) {
		// Even a single daily slot must retain the previous verified
		// recovery point while the configured bundle does not match.
		previous, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		sc.Retention.Daily = 1
		defer func() { sc.Retention.Daily = 30 }()
		st, err := run(otherIdentity)
		if err == nil || !strings.Contains(err.Error(), "verified backup "+st.Backup+" kept") || !strings.Contains(err.Error(), "key_identity_unexported") {
			t.Fatalf("run error: %v", err)
		}
		if !st.Success || st.FailedStage != "" || st.KeyIdentity == nil || st.KeyIdentity.Result != KeyIdentityUnexported {
			t.Fatalf("status %+v %+v", st, st.KeyIdentity)
		}
		recorded := verified(t, st)
		if st.Retention.NewestVerified != st.Backup {
			t.Fatalf("entry not ranked verified: %+v", st.Retention)
		}
		var prior []string
		for _, e := range previous {
			if strings.HasPrefix(e.Name(), "cp-") {
				prior = append(prior, e.Name())
			}
		}
		if len(prior) != 1 || len(st.Retention.Deleted) != 0 || st.Retention.Verified != 2 {
			t.Fatalf("retention on a key identity mismatch: prior %v, %+v", prior, st.Retention)
		}
		if _, err := VerifyBackup(filepath.Join(root, prior[0])); err != nil {
			t.Fatalf("prior recovery point: %v", err)
		}
		gauges(t, "1", "1")
		if ki, ok := statusKeyIdentity(t); !ok || ki["result"] != "unexported" || !strings.HasPrefix(ki["reason"].(string), "key_identity_unexported: ") {
			t.Fatalf("status.json key_identity %v", ki)
		}
		if _, _, err = openKeyBundle(otherBundle, otherWrap, recorded); err == nil {
			t.Fatal("the check reported a bundle a takeover would accept")
		}
	})

	t.Run("custody identity missing", func(t *testing.T) {
		st, err := run(filepath.Join(custody, "absent.json"))
		if err == nil || !strings.Contains(err.Error(), "key identity check is unavailable") {
			t.Fatalf("run error: %v", err)
		}
		if !st.Success || st.KeyIdentity == nil || st.KeyIdentity.Result != KeyIdentityUnavailable || !strings.HasPrefix(st.KeyIdentity.Reason, "custody_identity_unavailable: ") {
			t.Fatalf("status %+v %+v", st, st.KeyIdentity)
		}
		verified(t, st)
		gauges(t, "1", "1")
	})

	t.Run("not configured", func(t *testing.T) {
		st, err := run("")
		if err != nil || !st.Success || st.KeyIdentity != nil {
			t.Fatalf("run: %v %+v", err, st)
		}
		gauges(t, "0", "0")
		if ki, ok := statusKeyIdentity(t); ok {
			t.Fatalf("status.json carries key_identity without the setting: %v", ki)
		}
	})
}
