package diagnostics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/config"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

func TestRedactIsDefaultDenyForStrings(t *testing.T) {
	type nested struct {
		Listen string `json:"listen"`
		Secret string `json:"secret_file"`
	}
	type cfg struct {
		Listen   string            `json:"listen"`
		Token    string            `json:"token"`
		Empty    string            `json:"empty"`
		Enabled  bool              `json:"enabled"`
		Port     int               `json:"port"`
		Nested   *nested           `json:"nested,omitempty"`
		Missing  *nested           `json:"missing,omitempty"`
		Keys     []string          `json:"keys"`
		Headers  map[string]string `json:"headers"`
		Any      any               `json:"any"`
		Skipped  string            `json:"-"`
		internal string
	}
	in := cfg{Listen: "127.0.0.1:1", Token: "SENTINEL-TOKEN", Enabled: true, Port: 7, Nested: &nested{Listen: "127.0.0.1:2", Secret: "/SENTINEL/path"}, Keys: []string{"SENTINEL-KEY"}, Headers: map[string]string{"a": "SENTINEL-HEADER"}, Any: "SENTINEL-ANY", Skipped: "SENTINEL-SKIPPED", internal: "SENTINEL-INTERNAL"}
	raw, err := json.Marshal(Redact(in, map[string]bool{"listen": true, "nested.listen": true}))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if strings.Contains(s, "SENTINEL") {
		t.Fatalf("secret leaked: %s", s)
	}
	for _, want := range []string{`"listen":"127.0.0.1:1"`, `"listen":"127.0.0.1:2"`, `"token":"[redacted]"`, `"secret_file":"[redacted]"`, `"empty":""`, `"enabled":true`, `"port":7`, `"missing":null`, `"keys":"[redacted]"`, `"headers":"[redacted]"`, `"any":"[redacted]"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("missing %s in %s", want, s)
		}
	}
	if strings.Contains(s, "Skipped") || strings.Contains(s, "internal") {
		t.Fatal(s)
	}
}

// Every path and credential-bearing field of the real configuration types is
// redacted under the allow-lists the commands use.
func TestRealConfigurationsNeverExposeKnownSecretFields(t *testing.T) {
	cp := config.Config{
		OIDC:                     &config.OIDCConfig{Issuer: "https://SENTINEL-issuer.example", ClientID: "SENTINEL-client", ClientSecretFile: "/SENTINEL/oidc-secret"},
		Preview:                  &config.PreviewConfig{Listen: "127.0.0.1:9443", BaseOrigin: "https://SENTINEL-preview.example", TLSCertFile: "/SENTINEL/preview.crt", TLSKeyFile: "/SENTINEL/preview.key"},
		Metrics:                  &config.MetricsConfig{Listen: "127.0.0.1:9464"},
		PublicationBackendID:     "SENTINEL-backend",
		PublicationBackendSHA256: strings.Repeat("5", 64) + "SENTINEL",
		PublicationBackendScope:  "local",
		ExecutionSigningKeyFile:  "/SENTINEL/exec.key",
		Listen:                   "127.0.0.1:8443",
		ExternalOrigin:           "https://SENTINEL-console.example",
		DatabaseURLFile:          "/SENTINEL/database-url",
		TLSCertFile:              "/SENTINEL/tls.crt",
		TLSKeyFile:               "/SENTINEL/tls.key",
		NodeCACertFile:           "/SENTINEL/node-ca.crt",
		NodeCAKeyFile:            "/SENTINEL/node-ca.key",
	}
	node := nodeclient.Config{ExpectedNodeID: "SENTINEL-node", PublicationBackendFile: "/SENTINEL/backend.json", HelperSocket: "/SENTINEL/helper.sock", ServerURL: "https://SENTINEL-cp.example", ServerCAFile: "/SENTINEL/ca.pem", NodeCAFile: "/SENTINEL/node-ca.pem", TicketFile: "/SENTINEL/ticket", StateDirectory: "/SENTINEL/state", MetricsListen: "127.0.0.1:9465", LifecycleReconciliation: true}
	for name, v := range map[string]any{"control-plane": Redact(cp, ControlPlaneConfigAllow), "node": Redact(node, NodeConfigAllow)} {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "SENTINEL") {
			t.Fatalf("%s configuration leaked: %s", name, raw)
		}
		if !strings.Contains(string(raw), "127.0.0.1:94") {
			t.Fatalf("%s allow-listed listener missing: %s", name, raw)
		}
	}
}

func TestKernelSettingsAllowListOnly(t *testing.T) {
	root := t.TempDir()
	write := func(rel, value string) {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("kernel/osrelease", "6.8.0-45-generic\n")
	write("net/ipv4/ip_forward", "1\n")
	write("net/ipv6/conf/all/forwarding", "0\n")
	write("kernel/random/boot_id", "SENTINEL-not-allow-listed\n")
	write("vm/swappiness", strings.Repeat("9", 300))
	write("vm/max_map_count", "bad\x00value")
	if err := os.MkdirAll(filepath.Join(root, "fs"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "kernel/random/boot_id"), filepath.Join(root, "fs/file-max")); err != nil {
		t.Fatal(err)
	}
	got := KernelSettings(root)
	want := map[string]string{"kernel.osrelease": "6.8.0-45-generic", "net.ipv4.ip_forward": "1", "net.ipv6.conf.all.forwarding": "0"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("got %v", got)
		}
	}
	if KernelSettings(filepath.Join(root, "absent")) != nil {
		t.Fatal("absent root must yield nil")
	}
}

func TestHeaderAndBoundedVersion(t *testing.T) {
	h := NewHeader("control-plane", time.Unix(0, 0))
	// The bundle format is a Shapebox name; the pre-rename one is not written.
	if Format != "shapebox-diagnostics/v1" {
		t.Fatalf("Format = %q", Format)
	}
	if h.Format != Format || h.Component != "control-plane" || h.GeneratedAt.Location() != time.UTC || h.Build.GoVersion == "" {
		t.Fatal(h)
	}
	for raw, want := range map[string]string{"16.4 (Debian 16.4-1.pgdg120+2)": "16.4", "17beta1": "17", "secret": "unknown", "": "unknown"} {
		if got := BoundedVersion(raw); got != want {
			t.Fatal(raw, got)
		}
	}
}
