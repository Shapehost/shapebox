package cprecovery

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/config"
)

// Restore A into B, take a new backup of B and restore it into C. The two
// PostgreSQL clusters alternate roles. All three installations are distinct.
func TestInheritedSignerAcrossClusters(t *testing.T) {
	first := testServer(t)
	second := testServerAt(t, os.Getenv("SHAPEBOX_TEST_RESTORE_DATABASE_URL"))
	if clusterID(t, first) == clusterID(t, second) {
		t.Fatal("independent clusters required")
	}
	server, _ := publicSourceDB(t, first)
	cfg, err := config.Load(server)
	if err != nil {
		t.Fatal(err)
	}
	pg := os.Getenv("SHAPEBOX_TEST_POSTGRES_BIN")
	backup := func(c config.Config) VerifiedBackup {
		dir := filepath.Join(privateDir(t), "backup")
		if _, err := Backup(t.Context(), BackupOptions{Config: c, Output: dir, PostgresBin: pg}); err != nil {
			t.Fatal(err)
		}
		v, err := VerifyBackup(dir)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	a := backup(cfg)
	source := a.Manifest.Keys.ExecutionSigningPublicKey
	restore := func(s pgServer, v VerifiedBackup, origin, disposition string, probe bool) config.Config {
		owner, pw := s.role(managedRestoreRole)
		db := s.database(owner)
		fresh := newRestoreTarget(t, db, s.url(db, owner, pw, "public"))
		fresh.cfg.ExternalOrigin = origin
		opts := RestoreOptions{Backup: v.Dir, BackupManifestSHA256: v.ManifestSHA256, TargetConfigPath: fresh.configPath, PostgresBin: pg, Mode: ModeFenced, SourceExecutionKey: disposition}
		write := func(c config.Config) {
			raw, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			writeSecret(t, fresh.configPath, raw)
		}
		if probe {
			bad := fresh.cfg
			bad.ExecutionRetiredPublicKeys = []string{source}
			write(bad)
			if _, err := Restore(t.Context(), opts); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "previously excluded") {
				t.Fatal("inherited signer preflight", err)
			}
			fresh.untouched(t, s, "public")
		}
		write(fresh.cfg)
		r, err := Restore(t.Context(), opts)
		if err != nil || !r.Completed {
			t.Fatal("clean restore", err)
		}
		raw, err := privateJSON(r)
		if err != nil {
			t.Fatal(err)
		}
		fresh.cfg.RecoveryReceiptSHA256 = sha256Hex(raw)
		return fresh.cfg
	}
	b := backup(restore(second, a, "https://second.example", SourceExecutionKeyCompromised, false))
	c := restore(first, b, "https://third.example", SourceExecutionKeyRetained, true)
	id := backup(c).Manifest.Keys
	if id.ExcludedSignerSPKIs != executionSPKI(source) || !id.recordedRetired(b.Manifest.Keys.ExecutionSigningPublicKey) {
		t.Fatal("lost exclusion or retained signer")
	}
	c.ExecutionRetiredPublicKeys = []string{source}
	if _, _, err := loadInstallationAuthority(c); err == nil {
		t.Fatal("reintroduced excluded signer")
	}
}
