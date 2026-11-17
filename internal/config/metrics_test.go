package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMetricsConfigurationOptionalLoopbackAndDistinct(t *testing.T) {
	base := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "http://127.0.0.1:8443", DatabaseURLFile: "/private/db", DevLoopback: true}
	raw, _ := json.Marshal(base)
	if strings.Contains(string(raw), "metrics") || base.Validate() != nil {
		t.Fatal("metrics must be absent and inert by default")
	}
	ok := base
	ok.Metrics = &MetricsConfig{Listen: "127.0.0.1:9464"}
	if e := ok.Validate(); e != nil {
		t.Fatal(e)
	}
	for name, m := range map[string]MetricsConfig{
		"public":      {Listen: "0.0.0.0:9464"},
		"remote":      {Listen: "192.0.2.10:9464"},
		"hostname":    {Listen: "localhost:9464"},
		"sameport":    {Listen: "127.0.0.2:8443"},
		"missingport": {Listen: "127.0.0.1"},
		"zero":        {Listen: "127.0.0.1:0"},
	} {
		bad := base
		mc := m
		bad.Metrics = &mc
		if bad.Validate() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	explicit := base
	explicit.Metrics = &MetricsConfig{Listen: "192.0.2.10:9464", AllowNonLoopback: true}
	if e := explicit.Validate(); e != nil {
		t.Fatal("explicit protected-network opt-in rejected", e)
	}
	preview := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://console.control.test", DatabaseURLFile: "/private/db", TLSCertFile: "/private/cert", TLSKeyFile: "/private/key", NodeCACertFile: "/private/nodecert", NodeCAKeyFile: "/private/nodekey", ExecutionSigningKeyFile: "/private/exec", Preview: &PreviewConfig{Listen: "127.0.0.1:9443", BaseOrigin: "https://apps.preview.test", TLSCertFile: "/private/previewcert", TLSKeyFile: "/private/previewkey"}, Metrics: &MetricsConfig{Listen: "127.0.0.1:9443"}}
	if preview.Validate() == nil {
		t.Fatal("metrics sharing the preview port accepted")
	}
}

func TestMetricsConfigurationStrictJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "c.json")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"listen":"127.0.0.1:8443","external_origin":"http://127.0.0.1:8443","database_url_file":"/private/db","dev_loopback":true,"metrics":{"listen":"127.0.0.1:9464"}}`)
	c, err := Load(path)
	if err != nil || c.Metrics == nil || c.Metrics.Listen != "127.0.0.1:9464" {
		t.Fatal(c, err)
	}
	write(`{"listen":"127.0.0.1:8443","external_origin":"http://127.0.0.1:8443","database_url_file":"/private/db","dev_loopback":true,"metrics":{"listen":"127.0.0.1:9464","auth":"none"}}`)
	if _, err = Load(path); err == nil {
		t.Fatal("unknown metrics field accepted")
	}
}
