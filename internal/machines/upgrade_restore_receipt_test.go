package machines

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/cprecovery"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/migrations"
)

func upgradeReceiptSigner(t *testing.T) *executiongrant.Signer {
	t.Helper()
	raw, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := executiongrant.NewSigner(raw)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func upgradeRecoveryFixture(t *testing.T, signer *executiongrant.Signer) (config.Config, []byte, cprecovery.Receipt) {
	t.Helper()
	ca, _, err := nodepki.GenerateCA()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := nodepki.ParseCA(ca)
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		RecoveryReceiptFile: filepath.Join(t.TempDir(), "restore.json"), ExternalOrigin: "https://target.example",
		Listen: "127.0.0.1:8000", TLSCertFile: "/tls.crt", TLSKeyFile: "/tls.key", DatabaseURLFile: "/db",
		NodeCACertFile: "/ca.crt", NodeCAKeyFile: "/ca.key", ExecutionSigningKeyFile: "/signing.key",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	plan, err := json.Marshal(migrations.Embedded())
	if err != nil {
		t.Fatal(err)
	}
	r := cprecovery.Receipt{
		Format: "agents-cloud-control-plane-restore-receipt-v1", Mode: cprecovery.ModeTakeover, Completed: true,
		SourceOrigin: "https://source.example", TargetOrigin: cfg.ExternalOrigin, Schema: "cp",
		SourceSnapshotAt: time.Unix(100, 0).UTC(), RestoredAt: time.Unix(200, 0).UTC(),
		BackupManifestSHA256: upgradeHistoryHash([]byte("backup")), AttestationSHA256: upgradeHistoryHash([]byte("attestation")),
		Migrations: cprecovery.MigrationSummary{Version: int64(migrations.Version), PlanSHA256: upgradeHistoryHash(plan)},
		Keys:       cprecovery.KeyIdentity{NodeCACertSHA256: upgradeHistoryHash(cert.Raw), ExecutionSigningPublicKey: signer.PublicKey()},
		Artifacts:  &cprecovery.ArtifactVerification{}, Fencing: &cprecovery.FencingResult{},
	}
	return cfg, ca, r
}

func writeUpgradeReceipt(t *testing.T, cfg config.Config, r cprecovery.Receipt) {
	t.Helper()
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.RecoveryReceiptFile, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeReconcileReceiptSource(t *testing.T) {
	target, source := upgradeReceiptSigner(t), upgradeReceiptSigner(t)
	for _, name := range []string{"takeover", "retained", "already retained", "missing loaded predecessor", "compromised", "compromised still loaded", "legacy fenced", "missing disposition", "wrong key", "wrong CA", "wrong origin", "unprotected", "incomplete"} {
		t.Run(name, func(t *testing.T) {
			cfg, ca, r := upgradeRecoveryFixture(t, target)
			var retired []string
			var want string
			switch name {
			case "takeover":
				want = target.KeyID()
			case "retained", "already retained", "missing loaded predecessor", "compromised", "compromised still loaded", "missing disposition":
				r.Mode, r.Format, r.AttestationSHA256 = cprecovery.ModeFenced, "agents-cloud-control-plane-restore-receipt-v2", ""
				r.SourceKeys = &cprecovery.KeyIdentity{NodeCACertSHA256: upgradeHistoryHash([]byte("old CA")), ExecutionSigningPublicKey: source.PublicKey()}
				r.SourceExecutionKey = cprecovery.SourceExecutionKeyRetained
				retired = []string{source.PublicKey()}
				switch name {
				case "retained", "already retained":
					want = source.KeyID()
					if name == "already retained" {
						cfg.ExecutionRetiredPublicKeys = retired
					}
				case "missing loaded predecessor":
					retired = nil
				case "compromised", "compromised still loaded":
					r.SourceExecutionKey = cprecovery.SourceExecutionKeyCompromised
					if name == "compromised" {
						retired = nil
					} else {
						cfg.ExecutionRetiredPublicKeys = retired
					}
				case "missing disposition":
					r.SourceExecutionKey = ""
				}
			case "legacy fenced":
				r.Mode, r.AttestationSHA256 = cprecovery.ModeFenced, ""
			case "wrong key":
				r.Keys.ExecutionSigningPublicKey = source.PublicKey()
			case "wrong CA":
				r.Keys.NodeCACertSHA256 = upgradeHistoryHash(nil)
			case "wrong origin":
				r.TargetOrigin = "https://other.example"
			case "incomplete":
				r.Completed = false
			}
			writeUpgradeReceipt(t, cfg, r)
			if name == "unprotected" {
				if err := os.Chmod(cfg.RecoveryReceiptFile, 0644); err != nil {
					t.Fatal(err)
				}
			}
			store, err := NewStoreWithExecutionKeys(nil, target, retired)
			if err != nil {
				t.Fatal(err)
			}
			receipt, got, err := store.upgradeRestoreReceipt(cfg, ca, nil)
			if want == "" {
				if !errors.Is(err, ErrConflict) || got != (upgradeRestoreSource{}) || receipt.Completed {
					t.Fatal("untrusted receipt returned source evidence", err)
				}
			} else if err != nil || got != (upgradeRestoreSource{r.BackupManifestSHA256, r.Schema, want}) || !receipt.Completed {
				t.Fatal("wrong source binding", got, err)
			}
		})
	}
}

func TestUpgradeRestoreReceiptPin(t *testing.T) {
	signer := upgradeReceiptSigner(t)
	cfg, ca, r := upgradeRecoveryFixture(t, signer)
	store, err := NewStoreWithExecutionKeys(nil, signer, nil)
	if err != nil {
		t.Fatal(err)
	}
	writeUpgradeReceipt(t, cfg, r)
	raw, err := os.ReadFile(cfg.RecoveryReceiptFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RecoveryReceiptSHA256 = upgradeHistoryHash(raw)
	if _, _, err := store.upgradeRestoreReceipt(cfg, ca, nil); err != nil {
		t.Fatal(err)
	}
	r.RestoredAt = r.RestoredAt.Add(-time.Second)
	writeUpgradeReceipt(t, cfg, r)
	if _, _, err := store.upgradeRestoreReceipt(cfg, ca, nil); !errors.Is(err, ErrConflict) {
		t.Fatal("review accepted a substituted receipt", err)
	}
}
