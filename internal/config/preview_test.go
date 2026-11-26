package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPreviewConfigurationExplicitIsolatedAndLegacyOmitted(t *testing.T) {
	legacy := Config{Listen: "127.0.0.1:8080", ExternalOrigin: "http://127.0.0.1:8080", DatabaseURLFile: "/private/db", DevLoopback: true}
	if legacy.Validate() != nil {
		t.Fatal("legacydisabled")
	}
	raw, _ := json.Marshal(legacy)
	if strings.Contains(string(raw), "preview") {
		t.Fatal("legacyserializedpreview")
	}
	c := Config{Listen: "127.0.0.1:8443", ExternalOrigin: "https://console.control.test", DatabaseURLFile: "/private/db", TLSCertFile: "/private/cert", TLSKeyFile: "/private/key", NodeCACertFile: "/private/nodecert", NodeCAKeyFile: "/private/nodekey", ExecutionSigningKeyFile: "/private/exec", Preview: &PreviewConfig{Listen: "127.0.0.1:9443", BaseOrigin: "https://apps.preview.test", TLSCertFile: "/private/previewcert", TLSKeyFile: "/private/previewkey"}}
	if e := c.Validate(); e != nil {
		t.Fatal(e)
	}
	for name, mutate := range map[string]func(*Config){"dev": func(c *Config) { c.DevLoopback = true }, "signer": func(c *Config) { c.ExecutionSigningKeyFile = "" }, "sameport": func(c *Config) { c.Preview.Listen = "0.0.0.0:8443" }, "badport": func(c *Config) { c.Preview.Listen = "127.0.0.1:0" }, "samedomain": func(c *Config) { c.Preview.BaseOrigin = "https://apps.control.test" }, "http": func(c *Config) { c.Preview.BaseOrigin = "http://apps.preview.test" }, "tlsrelative": func(c *Config) { c.Preview.TLSKeyFile = "key" }, "authoritykey": func(c *Config) { c.Preview.TLSKeyFile = c.ExecutionSigningKeyFile }, "dashboardkey": func(c *Config) { c.Preview.TLSKeyFile = c.TLSKeyFile }, "dashboardcert": func(c *Config) { c.Preview.TLSCertFile = c.TLSCertFile }, "dashboardunderbase": func(c *Config) { c.ExternalOrigin = "https://console.apps.preview.test" }} {
		t.Run(name, func(t *testing.T) {
			bad := c
			p := *c.Preview
			bad.Preview = &p
			mutate(&bad)
			if bad.Validate() == nil {
				t.Fatal("invalidpreviewaccepted")
			}
		})
	}
}
