package cprecovery

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/executiongrant"
)

func TestPrepareSourceKeyCompromise(t *testing.T) {
	src, _, source := sourceKeys(t)
	cfg, _, target := sourceKeys(t)
	r := v2Receipt(target, source, SourceExecutionKeyRetained)
	cfg.ExternalOrigin = r.TargetOrigin
	cfg.ExecutionRetiredPublicKeys = otherPublicKeys(t, 2)
	pin := func(c config.Config, receipt Receipt) config.Config {
		c.RecoveryReceiptFile = writeReceipt(t, receipt)
		raw, err := os.ReadFile(c.RecoveryReceiptFile)
		if err != nil {
			t.Fatal(err)
		}
		c.RecoveryReceiptSHA256 = sha256Hex(raw)
		return c
	}
	cfg = pin(cfg, r)
	original, _ := os.ReadFile(cfg.RecoveryReceiptFile)
	for name, edit := range map[string]func(*config.Config, *Receipt){
		"compromised": func(_ *config.Config, r *Receipt) { r.SourceExecutionKey = SourceExecutionKeyCompromised },
		"takeover": func(_ *config.Config, r *Receipt) {
			r.Format = receiptFormat
			r.Mode = ModeTakeover
			r.SourceKeys = nil
			r.SourceExecutionKey = ""
			r.AttestationSHA256 = strings.Repeat("a", 64)
		},
		"legacy": func(_ *config.Config, r *Receipt) {
			r.Format = receiptFormat
			r.SourceKeys = nil
			r.SourceExecutionKey = ""
		},
		"incomplete": func(_ *config.Config, r *Receipt) { r.Completed = false },
		"listed": func(c *config.Config, _ *Receipt) {
			c.ExecutionRetiredPublicKeys = []string{source.ExecutionSigningPublicKey}
		},
		"source signer installed": func(c *config.Config, _ *Receipt) { c.ExecutionSigningKeyFile = src.ExecutionSigningKeyFile },
		"missing signer": func(c *config.Config, r *Receipt) {
			c.ExecutionSigningKeyFile = ""
			c.ExecutionRetiredPublicKeys = nil
			r.Keys.ExecutionSigningPublicKey = ""
			r.SourceKeys.ExecutionSigningPublicKey = ""
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, copy := cfg, r
			key := source
			copy.SourceKeys = &key
			edit(&c, &copy)
			refuseSourceChange(t, pin(c, copy))
		})
	}
	for _, value := range []string{"", strings.Repeat("0", 64)} {
		c := cfg
		c.RecoveryReceiptSHA256 = value
		refuseSourceChange(t, c)
	}
	out := filepath.Join(privateDir(t), "review.json")
	reserved := cfg
	reserved.OIDC = &config.OIDCConfig{Issuer: "https://identity.example", ClientID: "example", ClientSecretFile: out}
	if reserved.Validate() != nil {
		t.Fatal("invalid OIDC fixture")
	}
	if _, err := PrepareSourceKeyCompromise(reserved, out); !errors.Is(err, ErrRefused) {
		t.Fatal("used missing OIDC secret path")
	}
	change, err := PrepareSourceKeyCompromise(cfg, out)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(out)
	info, statErr := os.Stat(out)
	if err != nil || statErr != nil || info.Mode().Perm() != 0600 || change.PreviousSHA256 != cfg.RecoveryReceiptSHA256 || change.ProposedSHA256 != sha256Hex(raw) || change.SourceKeyID != executiongrant.KeyIDFor(source.ExecutionSigningPublicKey) {
		t.Fatal("incorrect proposal")
	}
	next := cfg
	next.RecoveryReceiptFile = out
	if _, err := LoadConfiguredReceipt(next); err == nil {
		t.Fatal("stale pin")
	}
	next.RecoveryReceiptSHA256 = change.ProposedSHA256
	got, err := LoadConfiguredReceipt(next)
	expected := r
	expected.SourceExecutionKey = SourceExecutionKeyCompromised
	if err != nil || !reflect.DeepEqual(got, expected) {
		t.Fatal("changed unrelated receipt fields", err)
	}
	_, id, err := loadInstallationAuthority(next)
	if err != nil || id.recordedRetired(source.ExecutionSigningPublicKey) {
		t.Fatal("source still trusted")
	}
	for _, key := range cfg.ExecutionRetiredPublicKeys {
		if !id.recordedRetired(key) {
			t.Fatal("unrelated key lost")
		}
	}
	for _, p := range []string{out, cfg.RecoveryReceiptFile} {
		if _, err := PrepareSourceKeyCompromise(cfg, p); !errors.Is(err, ErrRefused) {
			t.Fatal("overwrote receipt")
		}
	}
	unchanged, _ := os.ReadFile(cfg.RecoveryReceiptFile)
	candidate, _ := os.ReadFile(out)
	if !bytes.Equal(unchanged, original) || !bytes.Equal(candidate, raw) {
		t.Fatal("receipt bytes changed")
	}
}

func refuseSourceChange(t *testing.T, c config.Config) {
	t.Helper()
	out := filepath.Join(privateDir(t), "review.json")
	result, err := PrepareSourceKeyCompromise(c, out)
	if !errors.Is(err, ErrRefused) || result != (SourceKeyChange{}) {
		t.Fatal("expected refusal")
	}
	if _, err := os.Lstat(out); !os.IsNotExist(err) {
		t.Fatal("output on refusal")
	}
}
