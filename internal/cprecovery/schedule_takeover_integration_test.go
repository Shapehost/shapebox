package cprecovery

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/securityepoch"
	"github.com/shapehost/shapebox/migrations"
)

// Recover a scheduled backup after the source has gone away. The older
// custody bundle shares the origin and CA but predates a signing key rotation.
func TestScheduledTakeoverAcrossClusters(t *testing.T) {
	source := testServer(t)
	target := testServerAt(t, os.Getenv("SHAPEBOX_TEST_RESTORE_DATABASE_URL"))
	if clusterID(t, source) == clusterID(t, target) {
		t.Fatal("independent clusters required")
	}
	var binary string
	if os.Getenv("SHAPEBOX_TEST_RECOVERY_STARTUP") == "1" {
		binary = scheduledBinary(t)
	}
	pgBin := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN")
	backupKey := filepath.Join(privateDir(t), "backup.key")
	wrap := filepath.Join(privateDir(t), "custody.key")
	for _, k := range []string{backupKey, wrap} {
		if err := GenerateWrappingKey(k); err != nil {
			t.Fatal(err)
		}
	}
	stale, current := filepath.Join(privateDir(t), "previous.bundle"), filepath.Join(privateDir(t), "current.bundle")
	copies := privateDir(t)
	var dbName, origin, sourceDir string
	var status ScheduleStatus
	var expected KeyIdentity
	if !t.Run("schedule", func(t *testing.T) {
		s := testServer(t)
		server, name := publicSourceDB(t, s, `INSERT INTO projects(id,name) VALUES('scheduled','Before rotation')`)
		dbName, sourceDir = name, filepath.Dir(server)
		cfg, err := config.Load(server)
		if err != nil {
			t.Fatal(err)
		}
		origin = cfg.ExternalOrigin
		previous, err := ExportKeys(cfg, wrap, stale)
		if err != nil {
			t.Fatal(err)
		}
		signing, err := executiongrant.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		writeSecret(t, cfg.ExecutionSigningKeyFile, signing)
		cfg.ExecutionRetiredPublicKeys = []string{previous.ExecutionSigningPublicKey}
		serverBytes, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		writeSecret(t, server, serverBytes)
		identity := filepath.Join(privateDir(t), "identity.json")
		expected, err = ExportKeysWithIdentity(cfg, wrap, current, identity)
		if err != nil || expected.RetiredExecutionKeys != previous.ExecutionSigningPublicKey || previous.NodeCACertSHA256 != expected.NodeCACertSHA256 || previous.ExecutionSigningPublicKey == expected.ExecutionSigningPublicKey {
			t.Fatal("rotation", err)
		}
		sourceDB := s.open(s.url(name, "", "", ""))
		if observed, err := migrations.ApplyAndObserveSecurityFloor(t.Context(), sourceDB, securityepoch.Current); err != nil || observed.Floor != securityepoch.Current {
			t.Fatal("source release floor", err)
		}
		if _, err = sourceDB.Exec("UPDATE projects SET name='After rotation' WHERE id='scheduled'"); err != nil {
			t.Fatal(err)
		}
		role, password := s.role(managedVerifyRole)
		verify := filepath.Join(privateDir(t), "verify.url")
		writeSecret(t, verify, []byte(s.url("postgres", role, password, "")+"\n"))
		sc := ScheduleConfig{Version: 1, ServerConfig: server, BackupRoot: privateDir(t), PostgresBin: pgBin, VerifyDatabaseURLFile: verify,
			CustodyIdentityFile: identity, EncryptionKeyFile: backupKey, Timeout: "5m", Retention: RetentionPolicy{Daily: 1, MaxTotalBytes: 1 << 30}}
		before := scratchDatabases(t, s.admin)
		status, err = (ScheduleRun{Config: sc}).Run(t.Context())
		if err != nil || !status.Success || !status.Encrypted || status.SnapshotAt == nil || status.KeyIdentity == nil || status.KeyIdentity.Result != KeyIdentityExported ||
			status.RestoreCheck == nil || !status.RestoreCheck.Dropped || scratchDatabases(t, s.admin) != before {
			t.Fatal("scheduled backup", status.FailedStage, err)
		}
		if err = os.Rename(filepath.Join(sc.BackupRoot, status.Backup), filepath.Join(copies, status.Backup)); err != nil {
			t.Fatal(err)
		}
	}) {
		return
	}
	var exists bool
	if err := source.admin.QueryRow("SELECT EXISTS(SELECT FROM pg_database WHERE datname=$1)", dbName).Scan(&exists); err != nil || exists || !absent(sourceDir) {
		t.Fatal("source removal unconfirmed", err)
	}
	// Keep the monotonic reading for the elapsed interval. PostgreSQL
	// timestamps and the synthetic attestation use wall time.
	loss := time.Now()
	entry := filepath.Join(copies, status.Backup)
	files, err := entryListing(entry)
	if err != nil || len(files) != 2 {
		t.Fatal("retained entry", err)
	}
	record, verified, foreign := readRecord(entry, status.Backup, files)
	if !verified || foreign || record.ManifestSHA256 != status.ManifestSHA256 || !record.SnapshotAt.Equal(*status.SnapshotAt) {
		t.Fatal("retained record mismatch")
	}
	bundle, err := os.ReadFile(current)
	if err != nil || status.KeyIdentity.BundleSHA256 != sha256Hex(bundle) {
		t.Fatal("scheduled bundle pin", err)
	}
	backup := filepath.Join(privateDir(t), "unsealed")
	if digest, err := OpenSealed(filepath.Join(entry, sealedFile), backupKey, status.ManifestSHA256, backup); err != nil || digest != status.ManifestSHA256 {
		t.Fatal("unseal", err)
	}
	owner, pw := target.role(managedRestoreRole)
	name := target.database(owner)
	dsn := target.url(name, owner, pw, "public")
	fresh := newRestoreTarget(t, name, dsn)
	fresh.cfg.ExternalOrigin = origin
	raw, err := json.Marshal(fresh.cfg)
	if err != nil {
		t.Fatal(err)
	}
	writeSecret(t, fresh.configPath, raw)
	opts := RestoreOptions{Backup: backup, TargetConfigPath: fresh.configPath, PostgresBin: pgBin, Mode: ModeTakeover, KeyBundle: current, WrappingKey: wrap, Timeout: 5 * time.Minute}
	refuseUntouched := func(stage string) {
		t.Helper()
		if _, err := Restore(t.Context(), opts); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), ": "+stage+":") {
			t.Fatal("expected refusal at", stage, err)
		}
		fresh.untouched(t, target, "public")
		if _, err := LoadReceipt(fresh.cfg.RecoveryReceiptFile); !errors.Is(err, errStartup) {
			t.Fatal("missing receipt must refuse startup", err)
		}
	}
	refuseUntouched("identity")
	evidence, err := json.Marshal(Attestation{Version: 1, BackupManifestSHA256: status.ManifestSHA256, OriginalOrigin: origin, OriginalFencedBy: "isolated fixture database removed", OriginalFencedAt: loss.UTC(), NoWritesAfterBackup: true})
	if err != nil {
		t.Fatal(err)
	}
	opts.AttestationPath = filepath.Join(privateDir(t), "attestation.json")
	// A second, affirmative assertion cannot supersede a contradictory
	// history. Refuse before installing even the matching key bundle.
	writeSecret(t, opts.AttestationPath, append([]byte(`{"no_writes_after_backup":false,`), evidence[1:]...))
	refuseUntouched("identity")
	writeSecret(t, opts.AttestationPath, evidence)
	// Even a valid attestation cannot replace missing verification history.
	refuseUntouched("target_configuration")
	fresh.cfg.ExecutionRetiredPublicKeys = []string{expected.RetiredExecutionKeys}
	raw, err = json.Marshal(fresh.cfg)
	if err != nil {
		t.Fatal(err)
	}
	premature := fresh.cfg
	premature.RecoveryReceiptSHA256 = strings.Repeat("a", 64)
	pinned, err := json.Marshal(premature)
	if err != nil {
		t.Fatal(err)
	}
	writeSecret(t, fresh.configPath, pinned)
	refuseUntouched("target_configuration")
	writeSecret(t, fresh.configPath, raw)
	opts.KeyBundle = stale
	refuseUntouched("keys")
	opts.KeyBundle = current
	opts.BackupManifestSHA256 = strings.Repeat("0", 64)
	refuseUntouched("verify_backup")
	opts.BackupManifestSHA256 = status.ManifestSHA256
	r, err := Restore(t.Context(), opts)
	if err != nil || !r.Completed || r.CleanupSyncUnconfirmed {
		t.Fatal("restore", err)
	}
	db := target.open(dsn)
	// Derive the pin from Restore's successful result, independently of
	// the bytes found on disk, including createPrivateJSON's final LF.
	expectedReceipt, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	expectedReceipt = append(expectedReceipt, '\n')
	fresh.cfg.RecoveryReceiptSHA256 = sha256Hex(expectedReceipt)
	installed, err := os.ReadFile(fresh.cfg.RecoveryReceiptFile)
	if err != nil || !bytes.Equal(installed, expectedReceipt) {
		t.Fatal("installed receipt differs from successful restore result", err)
	}
	// A matching pin authenticates bytes, not the claim that a completed
	// takeover could have retired the original node certificates.
	contradictory := r
	f := *r.Fencing
	f.RetiredCertificates = 1
	contradictory.Fencing = &f
	bad, err := json.Marshal(contradictory)
	if err != nil {
		t.Fatal(err)
	}
	check := fresh.cfg
	check.RecoveryReceiptFile = filepath.Join(privateDir(t), "contradictory.json")
	writeSecret(t, check.RecoveryReceiptFile, bad)
	check.RecoveryReceiptSHA256 = sha256Hex(bad)
	if _, err := LoadConfiguredReceipt(check); !errors.Is(err, errStartup) {
		t.Fatal("accepted contradictory takeover with matching pin", err)
	}
	receipt, err := LoadConfiguredReceipt(fresh.cfg)
	if err != nil || !receipt.Completed || receipt.Mode != ModeTakeover || receipt.BackupManifestSHA256 != status.ManifestSHA256 ||
		!receipt.SourceSnapshotAt.Equal(*status.SnapshotAt) || receipt.AttestationSHA256 != sha256Hex(evidence) || receipt.Keys != expected ||
		receipt.CheckDatabase(t.Context(), db) != nil {
		t.Fatal("takeover receipt", err)
	}
	_, keys, err := loadInstallationAuthority(fresh.cfg)
	if err != nil || keys != expected {
		t.Fatal("restored key identity", err)
	}
	var marker string
	if err := db.QueryRow("SELECT name FROM projects WHERE id='scheduled'").Scan(&marker); err != nil || marker != "After rotation" {
		t.Fatal("restored marker", err)
	}
	t.Logf("verified tables=%d rows=%d snapshot age at confirmed loss=%s loss through checks including refusals=%s", status.RestoreCheck.Tables, status.RestoreCheck.Rows, loss.Sub(*status.SnapshotAt), time.Since(loss))

	if binary == "" {
		return
	}
	cfg, roots, started := prepareScheduledStartup(t, fresh)
	floor, err := migrations.ReadSecurityFloor(t.Context(), db)
	if err != nil || floor.Floor != securityepoch.Current {
		t.Fatal("takeover release floor", err)
	}
	t.Run("missing_receipt", func(t *testing.T) {
		missing := cfg
		missing.RecoveryReceiptFile = filepath.Join(privateDir(t), "absent.json")
		refuseScheduledStartup(t, binary, missing, scheduledReceiptRefusal)
	})
	t.Run("changed_receipt", func(t *testing.T) {
		changed := cfg
		changed.RecoveryReceiptFile = filepath.Join(privateDir(t), "changed.json")
		writeSecret(t, changed.RecoveryReceiptFile, append(expectedReceipt, ' '))
		refuseScheduledStartup(t, binary, changed, scheduledReceiptRefusal)
	})
	t.Run("contradictory_receipt", func(t *testing.T) {
		changed := cfg
		changed.RecoveryReceiptFile = check.RecoveryReceiptFile
		changed.RecoveryReceiptSHA256 = check.RecoveryReceiptSHA256
		refuseScheduledStartup(t, binary, changed, scheduledReceiptRefusal)
	})
	t.Run("missing_history", func(t *testing.T) {
		changed := cfg
		changed.ExecutionRetiredPublicKeys = nil
		refuseScheduledStartup(t, binary, changed, "control plane failed: restored installation retired execution keys conflict with the restore receipt\n")
	})
	t.Run("wrong_signer", func(t *testing.T) {
		mixed := cfg
		mixed.ExecutionSigningKeyFile = filepath.Join(privateDir(t), "different.key")
		signer, err := executiongrant.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		writeSecret(t, mixed.ExecutionSigningKeyFile, signer)
		r, err := LoadConfiguredReceipt(mixed)
		if err != nil || r.CheckDatabase(t.Context(), db) != nil {
			t.Fatal("unrelated signer failed before key comparison")
		}
		material, got, err := loadInstallationKeys(mixed)
		if err != nil || got.NodeCACertSHA256 != expected.NodeCACertSHA256 || got.ExecutionSigningPublicKey == expected.ExecutionSigningPublicKey || r.CheckKeys([]byte(material.NodeCACertPEM), got.ExecutionSigningPublicKey) != errStartup {
			t.Fatal("expected only a signing key mismatch", err)
		}
		refuseScheduledStartup(t, binary, mixed, keyRefusal)
	})
	t.Run("ready", func(t *testing.T) {
		probeScheduledStartup(t, binary, fresh.configPath, cfg, roots, started, floor.Floor, func(ctx context.Context, _ *http.Client, _ *http.Transport) {
			var name string
			if err := db.QueryRowContext(ctx, "SELECT name FROM projects WHERE id='scheduled'").Scan(&name); err != nil || name != "After rotation" {
				t.Fatal("missing takeover marker while serving", err)
			}
			if got, err := migrations.ReadSecurityFloor(ctx, db); err != nil || got != floor {
				t.Fatal("changed takeover release floor", err)
			}
			t.Logf("loss through TLS readiness, metrics and marker including refusal probes=%s", time.Since(loss))
		})
	})
}
