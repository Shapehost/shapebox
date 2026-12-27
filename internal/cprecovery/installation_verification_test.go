package cprecovery

import (
	"os"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/config"
)

func TestInstallationAuthorityUsesReceiptHistory(t *testing.T) {
	_, _, source := sourceKeys(t)
	cfg, material, active := sourceKeys(t)
	next, _, verify := sourceKeys(t)
	r := v2Receipt(active, source, SourceExecutionKeyRetained)
	cfg.ExternalOrigin = r.TargetOrigin
	cfg.RecoveryReceiptFile = writeReceipt(t, r)
	raw, err := os.ReadFile(cfg.RecoveryReceiptFile)
	if err != nil {
		t.Fatal(err)
	}
	cfg.RecoveryReceiptSHA256 = sha256Hex(raw)
	cfg.NodeCAVerifyCertFiles = []string{next.NodeCACertFile}
	got, id, err := loadInstallationAuthority(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got != material || id.VerifyCACertSHA256 != verify.NodeCACertSHA256 || id.VerifyCASPKISHA256 != verify.NodeCASPKISHA256 || id.RetiredExecutionKeys != source.ExecutionSigningPublicKey {
		t.Fatal("backup must record the staged CA and receipt-only key while exporting only active material")
	}
	cfg.ExecutionRetiredPublicKeys = []string{source.ExecutionSigningPublicKey}
	if _, listed, err := loadInstallationAuthority(cfg); err != nil || listed != id {
		t.Fatal("explicitly listing the retained key changed the effective identity", err)
	}

	r.SourceExecutionKey = SourceExecutionKeyCompromised
	cfg.RecoveryReceiptFile = writeReceipt(t, r)
	cfg.RecoveryReceiptSHA256 = ""
	if _, _, err := loadInstallationAuthority(cfg); err == nil {
		t.Fatal("listed compromised key accepted")
	}
	cfg.ExecutionRetiredPublicKeys = nil
	if _, clean, err := loadInstallationAuthority(cfg); err != nil || clean.RetiredExecutionKeys != "" {
		t.Fatal("compromised key must be absent", err)
	}
}

func TestInstallationAuthorityRefusesUnverifiedHistory(t *testing.T) {
	src, _, source := sourceKeys(t)
	cfg, _, active := sourceKeys(t)
	r := v2Receipt(active, source, SourceExecutionKeyRetained)
	cfg.ExternalOrigin = r.TargetOrigin
	cfg.RecoveryReceiptFile = writeReceipt(t, r)
	for name, change := range map[string]func(*config.Config){
		"wrong pin":       func(c *config.Config) { c.RecoveryReceiptSHA256 = strings.Repeat("0", 64) },
		"wrong origin":    func(c *config.Config) { c.ExternalOrigin = r.SourceOrigin },
		"wrong signer":    func(c *config.Config) { c.ExecutionSigningKeyFile = src.ExecutionSigningKeyFile },
		"source CA":       func(c *config.Config) { c.NodeCAVerifyCertFiles = []string{src.NodeCACertFile} },
		"unreadable CA":   func(c *config.Config) { c.NodeCAVerifyCertFiles = []string{src.NodeCACertFile + ".missing"} },
		"too many keys":   func(c *config.Config) { c.ExecutionRetiredPublicKeys = otherPublicKeys(t, 4) },
		"missing receipt": func(c *config.Config) { c.RecoveryReceiptFile += ".missing" },
	} {
		t.Run(name, func(t *testing.T) {
			test := cfg
			change(&test)
			m, id, err := loadInstallationAuthority(test)
			if err == nil || m != (keyMaterial{}) || !id.empty() {
				t.Fatal("expected refusal without key material or identity")
			}
		})
	}
}
