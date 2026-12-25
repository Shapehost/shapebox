//go:build integration

package machines

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/cprecovery"
)

// Unlike the publication drill, remove the source schema before either
// restore. Only the logical backup, keys and client expectations survive.
func TestRuntimeReplayAfterSourceRemoval(t *testing.T) {
	bin, url := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN"), os.Getenv("SHAPEBOX_TEST_RESTORE_DATABASE_URL")
	sourceURL := os.Getenv("SHAPEBOX_TEST_DATABASE_URL")
	if bin == "" || url == "" || sourceURL == "" {
		t.Skip("requires separate disposable PostgreSQL clusters and client tools")
	}
	ctx := t.Context()
	source, admin := openTarget(t, sourceURL), openTarget(t, url)
	cluster := func(db *sql.DB) string {
		t.Helper()
		var id string
		if err := db.QueryRowContext(ctx, "SELECT system_identifier::text FROM pg_catalog.pg_control_system()").Scan(&id); err != nil || id == "" {
			t.Fatal("cluster identity", err)
		}
		return id
	}
	if cluster(source) == cluster(admin) {
		t.Fatal("restore requires a second cluster")
	}
	backup := filepath.Join(recoveryDir(t), "backup")
	keys := recoveryDir(t)
	wrap, bundle := filepath.Join(keys, "wrap"), filepath.Join(keys, "bundle")
	var schema, origin string
	var verify func(*testing.T, *sql.DB, bool)
	if !t.Run("source", func(t *testing.T) {
		_, db, _, cert, c := snapshotFixture(t, false, true)
		if err := db.QueryRowContext(ctx, "SELECT current_schema()").Scan(&schema); err != nil || !schemaExists(t, source, schema) {
			t.Fatal("missing source schema", err)
		}
		verify = pruneRecoveryReports(t, recoverySource{ctx: ctx, db: db, cert: cert, operation: c.OperationID})
		cfg, _ := recoverySourceConfig(t, recoveryDir(t), schema)
		origin = cfg.ExternalOrigin
		if err := cprecovery.GenerateWrappingKey(wrap); err != nil {
			t.Fatal(err)
		}
		if _, err := cprecovery.ExportKeys(cfg, wrap, bundle); err != nil {
			t.Fatal(err)
		}
		manifest, err := cprecovery.Backup(ctx, cprecovery.BackupOptions{Config: cfg, Output: backup, PostgresBin: bin})
		if err != nil || manifest.Artifacts.References != 0 {
			t.Fatal("database-only backup", err)
		}
	}) {
		return
	}
	if verify == nil {
		t.Skip("run with the source subtest to prepare both restores")
	}
	if schemaExists(t, source, schema) {
		t.Fatal("source schema survived cleanup")
	}
	verified, err := cprecovery.VerifyBackup(backup)
	if err != nil {
		t.Fatal(err)
	}
	attestation := filepath.Join(keys, "attestation.json")
	raw, err := json.Marshal(cprecovery.Attestation{Version: 1, BackupManifestSHA256: verified.ManifestSHA256, OriginalOrigin: origin, OriginalFencedBy: "fixture source schema removed", OriginalFencedAt: time.Now().UTC(), NoWritesAfterBackup: true})
	if err != nil {
		t.Fatal(err)
	}
	writePrivate(t, attestation, raw)
	t.Run("fenced", func(t *testing.T) {
		target := newTarget(t, admin, url, schema, "https://restored.dr.test")
		receipt, err := cprecovery.Restore(ctx, cprecovery.RestoreOptions{Backup: backup, TargetConfigPath: target.configPath, PostgresBin: bin, Mode: cprecovery.ModeFenced, SourceExecutionKey: cprecovery.SourceExecutionKeyRetained})
		if err != nil || !receipt.Completed || receipt.Fencing == nil || receipt.Fencing.RevokedNodes < 1 || receipt.Fencing.RetiredCertificates < 1 {
			t.Fatal("failed to fence restored node", err)
		}
		verify(t, openTarget(t, target.dsn), true)
	})
	t.Run("takeover", func(t *testing.T) {
		target := newTarget(t, admin, url, schema, origin)
		receipt, err := cprecovery.Restore(ctx, cprecovery.RestoreOptions{Backup: backup, TargetConfigPath: target.configPath, PostgresBin: bin, Mode: cprecovery.ModeTakeover, KeyBundle: bundle, WrappingKey: wrap, AttestationPath: attestation})
		if err != nil || !receipt.Completed || receipt.Fencing == nil || receipt.Fencing.RevokedNodes != 0 || receipt.Fencing.RetiredCertificates != 0 || receipt.AttestationSHA256 == "" {
			t.Fatal("failed to preserve node identity", err)
		}
		verify(t, openTarget(t, target.dsn), false)
	})
}
