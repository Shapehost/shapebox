package cprecovery

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/config"
)

// A fully migrated schema can still be the wrong restored installation.
// Require the receipt's database checks in the actual backup snapshot.
func TestBackupReceiptSnapshot(t *testing.T) {
	server, admin, schema := scheduleSource(t)
	cfg, err := config.Load(server)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := readMigrations(t.Context(), admin, schema)
	if err != nil || len(rows) < 2 {
		t.Fatal("expected migrated fixture", err)
	}
	_, target, err := loadInstallationKeys(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, _, source := sourceKeys(t)
	r := v2Receipt(target, source, SourceExecutionKeyRetained)
	r.TargetOrigin, r.Schema = cfg.ExternalOrigin, schema
	// Migrations added after a restore must remain acceptable.
	prefix := migrationState(rows[:len(rows)-1])
	r.Migrations = MigrationSummary{Version: prefix.Version, PlanSHA256: prefix.PlanSHA256}
	cfg.RecoveryReceiptFile = writeReceipt(t, r)
	original, err := readProtected(cfg.RecoveryReceiptFile, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	run := func(t *testing.T, c config.Config, stage string) {
		t.Helper()
		out := filepath.Join(privateDir(t), "backup")
		m, err := Backup(t.Context(), BackupOptions{Config: c, Output: out, PostgresBin: os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN")})
		if stage == "" {
			if err != nil {
				t.Fatal(err)
			}
			v, err := VerifyBackup(out)
			if err != nil || v.Manifest.Keys != m.Keys || !m.Keys.recordedRetired(source.ExecutionSigningPublicKey) {
				t.Fatal("missing restored execution history", err)
			}
			return
		}
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), ": "+stage+":") {
			t.Fatal("unexpected refusal stage", stage, err)
		}
		if _, err := os.Lstat(filepath.Join(out, manifestFile)); !os.IsNotExist(err) {
			t.Fatal("published incomplete backup")
		}
		if stage != "seal" {
			if _, err := os.Lstat(filepath.Join(out, dumpFile)); !os.IsNotExist(err) {
				t.Fatal("dumped a refused snapshot")
			}
		}
	}
	t.Run("wrong_pin", func(t *testing.T) {
		bad := cfg
		bad.RecoveryReceiptSHA256 = strings.Repeat("0", 64)
		run(t, bad, "preflight")
	})
	t.Run("wrong_schema", func(t *testing.T) {
		other, _, _ := scheduleSource(t)
		c, err := config.Load(other)
		if err != nil {
			t.Fatal(err)
		}
		bad := cfg
		bad.DatabaseURLFile = c.DatabaseURLFile
		run(t, bad, "snapshot")
	})
	t.Run("wrong_prefix", func(t *testing.T) {
		wrong, bad := r, cfg
		wrong.Migrations.PlanSHA256 = strings.Repeat("0", 64)
		bad.RecoveryReceiptFile = writeReceipt(t, wrong)
		run(t, bad, "snapshot")
	})
	t.Run("unpinned_receipt_drift", func(t *testing.T) {
		saved := artifactsWritten
		t.Cleanup(func() {
			artifactsWritten = saved
			writeSecret(t, cfg.RecoveryReceiptFile, original)
		})
		// Still decodes to the same receipt and effective key set.
		artifactsWritten = func(string) {
			writeSecret(t, cfg.RecoveryReceiptFile, append(original, '\n'))
		}
		run(t, cfg, "seal")
	})
	t.Run("active_signer_drift", func(t *testing.T) {
		ordinary := cfg
		ordinary.RecoveryReceiptFile = ""
		_, other, _ := sourceKeys(t)
		signer, err := os.ReadFile(cfg.ExecutionSigningKeyFile)
		if err != nil {
			t.Fatal(err)
		}
		saved := artifactsWritten
		t.Cleanup(func() {
			artifactsWritten = saved
			writeSecret(t, cfg.ExecutionSigningKeyFile, signer)
		})
		artifactsWritten = func(string) {
			writeSecret(t, cfg.ExecutionSigningKeyFile, []byte(other.ExecutionSigningKeyPEM))
		}
		run(t, ordinary, "seal")
	})
	t.Run("unpinned", func(t *testing.T) { run(t, cfg, "") })
	t.Run("pinned", func(t *testing.T) {
		pinned := cfg
		pinned.RecoveryReceiptSHA256 = sha256Hex(original)
		run(t, pinned, "")
	})
}
