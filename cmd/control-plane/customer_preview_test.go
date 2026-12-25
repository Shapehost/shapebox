package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
)

func TestCustomerReview(t *testing.T) {
	cfg := config.Config{Listen: "127.0.0.1:443", ExternalOrigin: "https://console.example.com", DatabaseURLFile: "/db", TLSCertFile: "/cert", TLSKeyFile: "/key", NodeCACertFile: "/nodecert", NodeCAKeyFile: "/nodekey", ExecutionSigningKeyFile: "/sign"}
	if r, err := loadCustomerReview(cfg, "", ""); err != nil || r != nil {
		t.Fatal("unexpected default publication")
	}
	path := filepath.Join(t.TempDir(), "review")
	now := time.Now().UTC()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), BasicConstraintsValid: true, IsCA: true, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	good := customerReview{Version: 1, Dashboard: cfg.ExternalOrigin, Shared: "https://shared.example.net", Preview: config.PreviewConfig{Listen: "127.0.0.1:9443", BaseOrigin: "https://apps.example.org", TLSCertFile: "/customer-cert", TLSKeyFile: "/customer-key"}, Installation: strings.Repeat("a", 64), Project: strings.Repeat("b", 32), Binding: strings.Repeat("c", 32), Generation: 1, Assignment: "/assignment", AssignmentSHA256: strings.Repeat("d", 64), OperatorSocket: "/socket", OperatorKey: fmt.Sprintf("%x", []byte(pub)), ReviewedSite: "example.org", Dedicated: true, RootDER: der, Start: now.Add(-time.Minute), End: now.Add(time.Minute)}
	encode := func(r customerReview) []byte {
		t.Helper()
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	save := func(b []byte) string {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%x", sha256.Sum256(b))
	}
	raw := encode(good)
	pin := save(raw)
	if got, err := loadCustomerReview(cfg, path, pin); err != nil || got == nil || got.Binding != good.Binding {
		t.Fatal("valid review", err)
	}
	refuse := func(c config.Config, digest string) {
		t.Helper()
		if r, err := loadCustomerReview(c, path, digest); err != errCustomerStartup || r != nil {
			t.Fatal("invalid review accepted or leaked error", err)
		}
	}
	refuse(cfg, "")
	refuse(cfg, strings.Repeat("e", 64))
	shared := cfg
	shared.Preview = &good.Preview
	refuse(shared, pin)
	dev := cfg
	dev.DevLoopback = true
	refuse(dev, pin)
	refuse(cfg, save(append([]byte(`{"Version":1,`), raw[1:]...)))
	next := good
	next.MinimumInvalidThrough, next.Generation = 1, 2
	if got, err := loadCustomerReview(cfg, path, save(encode(next))); err != nil || got == nil {
		t.Fatal("first generation after withdrawal", err)
	}
	private := good
	private.Preview.BaseOrigin = "https://apps.tenant.github.io"
	private.ReviewedSite = "tenant.github.io"
	if got, err := loadCustomerReview(cfg, path, save(encode(private))); err != nil || got == nil {
		t.Fatal("browser site under private suffix", err)
	}
	private.ReviewedSite = "github.io"
	refuse(cfg, save(encode(private)))
	for name, change := range map[string]func(*customerReview){
		"wrong reviewed site":    func(r *customerReview) { r.ReviewedSite = "other.org" },
		"at withdrawal floor":    func(r *customerReview) { r.MinimumInvalidThrough = 1 },
		"below withdrawal floor": func(r *customerReview) { r.MinimumInvalidThrough = 2 },
		"offset":                 func(r *customerReview) { r.End = r.End.In(time.FixedZone("east", 3*3600)) },
		"expired":                func(r *customerReview) { r.End = now.Add(-time.Second) },
		"wrong dashboard":        func(r *customerReview) { r.Dashboard = "https://other.example.com" },
		"shared registration":    func(r *customerReview) { r.Shared = "https://shared.example.org" },
		"dashboard key":          func(r *customerReview) { r.Preview.TLSKeyFile = cfg.TLSKeyFile },
		"reused port":            func(r *customerReview) { r.Preview.Listen = cfg.Listen },
		"invalid dashboard root": func(r *customerReview) { r.DashboardRootDER = []byte("invalid") },
		"invalid root":           func(r *customerReview) { r.RootDER = nil },
		"withdrawal floor":       func(r *customerReview) { r.MinimumInvalidThrough = -1 },
		"missing operator":       func(r *customerReview) { r.OperatorKey = "" },
		"relative socket":        func(r *customerReview) { r.OperatorSocket = "socket" },
		"invalid generation":     func(r *customerReview) { r.Generation = 1 << 53 },
		"no dedication":          func(r *customerReview) { r.Dedicated = false },
	} {
		r := good
		change(&r)
		digest := save(encode(r))
		if got, err := loadCustomerReview(cfg, path, digest); got != nil || err != errCustomerStartup {
			t.Fatalf("unexpected result for %s: %v", name, err)
		}
	}
	save(raw)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	refuse(cfg, pin)
}

func TestCustomerPreviewFlagConflicts(t *testing.T) {
	oldArgs, oldFlags := os.Args, flag.CommandLine
	defer func() { os.Args, flag.CommandLine = oldArgs, oldFlags }()
	const file = "--customer-preview-review=/review"
	pin := "--customer-preview-sha256=" + strings.Repeat("a", 64)
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"empty pair", []string{"--customer-preview-review=", "--customer-preview-sha256="}},
		{"empty shared fallback", []string{"--preview", "--customer-preview-review=", "--customer-preview-sha256="}},
		{"missing review", []string{pin}},
		{"missing digest", []string{file}},
		{"empty first review", []string{"--customer-preview-review=", file, pin}},
		{"empty first digest", []string{"--customer-preview-sha256=", file, pin}},
		{"duplicate review", []string{file, pin, file}},
		{"duplicate digest", []string{file, pin, pin}},
		{"changed review", []string{file, pin, "--customer-preview-review", "/other"}},
		{"changed digest", []string{file, pin, "--customer-preview-sha256", strings.Repeat("b", 64)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
			os.Args = append([]string{"control-plane", "--config", "/unused"}, tc.args...)
			if run() != errCustomerStartup {
				t.Fatal("expected customer flag refusal before opening configuration")
			}
		})
	}
	for _, other := range []string{"--preview", "--historical-recovery"} {
		flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
		os.Args = []string{"control-plane", "--config", "/unused", "--customer-preview-review", "/unused", "--customer-preview-sha256", "unused", other}
		err := run()
		if err == nil || (other == "--preview" && err != errCustomerStartup) || (other == "--historical-recovery" && !strings.Contains(err.Error(), "historical recovery cannot enable")) {
			t.Fatal("expected refusal before opening configuration", other, err)
		}
	}
}
