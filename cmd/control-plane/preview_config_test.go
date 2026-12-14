package main

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/config"
)

func TestPreviewStartupGuidanceBeforeDatabase(t *testing.T) {
	t.Setenv("SHAPEBOX_LOG_FORMAT", "")
	oldArgs, oldFlags := os.Args, flag.CommandLine
	defer func() { os.Args, flag.CommandLine = oldArgs, oldFlags }()
	path := filepath.Join(t.TempDir(), "private-config.json")
	for _, tc := range []struct{ name, dashboard, base, want string }{
		{"same site", "https://console.secret-example.test", "https://apps.secret-example.test", "same browser site"},
		{"different ports", "https://console.secret-example.test:8443", "https://apps.secret-example.test:9443", "same browser site"},
		{"nested", "https://console.github.io", "https://github.io", "one host is under the other"},
		{"suffix", "https://console.secret-example.test", "https://co.uk", "public suffix"},
		{"format", "https://console.secret-example.test", "https://private-value@apps.example.test", "without paths"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := config.Config{Listen: "127.0.0.1:8443", ExternalOrigin: tc.dashboard, DatabaseURLFile: "/private-value/db", NodeCACertFile: "/private-value/ca", NodeCAKeyFile: "/private-value/key", ExecutionSigningKeyFile: "/private-value/sign", Preview: &config.PreviewConfig{Listen: "127.0.0.1:9443", BaseOrigin: tc.base}}
			data, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			for _, enabled := range []bool{false, true} {
				os.Args = []string{"control-plane", "--config", path}
				if enabled {
					os.Args = append(os.Args, "--preview")
				}
				flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
				err = run()
				if err == nil {
					t.Fatal("invalid origins accepted")
				}
				for _, want := range []string{"external_origin", "preview.base_origin", tc.want, "omit the preview block and --preview"} {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("missing %q in %v", want, err)
					}
				}
				for _, secret := range []string{tc.dashboard, tc.base, path, "secret-example", "private-value"} {
					if strings.Contains(err.Error(), secret) {
						t.Fatal("origin or path leaked")
					}
				}
			}
		})
	}
	if err := os.WriteFile(path, []byte(`{"private-unknown-key":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	os.Args = []string{"control-plane", "--config", path}
	flag.CommandLine = flag.NewFlagSet("test", flag.ContinueOnError)
	if err := run(); err == nil || err.Error() != "invalid configuration" {
		t.Fatal("unexpected configuration error", err)
	}
}
