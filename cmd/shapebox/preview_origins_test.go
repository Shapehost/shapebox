package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestDiagnosticsPreviewOrigins(t *testing.T) {
	for _, tc := range []struct{ name, dashboard, base, want string }{
		{"independent", "https://console.example.com", "https://box.example.net", "share a browser site"},
		{"private suffix", "https://console.example.com", "https://github.io", "each preview host on its own site"},
		{"sibling", "https://console.example.com", "https://box.example.com", ""},
		{"port", "https://console.example.com:8443", "https://box.example.com:9443", ""},
		{"nested", "https://console.github.io", "https://github.io", ""},
		{"public suffix", "https://console.example.com", "https://co.uk", ""},
		{"missing", "", "https://box.example.net", ""},
		{"credentials", "https://" + diagnosticsSentinel + "@console.example.com", "https://box.example.net", ""},
		{"bad scheme", "https://console.example.com", "http://box.example.net", ""},
		{"slash", "https://console.example.com", "https://box.example.net/", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			err := run([]string{"diagnostics", "preview-origins", "--dashboard", tc.dashboard, "--base", tc.base}, &out)
			if tc.want == "" {
				if err == nil || out.Len() != 0 {
					t.Fatal("accepted invalid origins")
				}
				assertNoDiagnosticsSecrets(t, err.Error(), tc.dashboard, tc.base)
			} else if err != nil || !strings.Contains(out.String(), tc.want) || !strings.Contains(out.String(), "DNS, ownership and TLS remain unchecked") {
				t.Fatal(err, out.String())
			}
			assertNoDiagnosticsSecrets(t, out.String(), tc.dashboard, tc.base)
		})
	}
	for _, args := range [][]string{{}, {"--config", diagnosticsSentinel}, {"--dashboard=https://console.example.com", "--base=https://box.example.com", "--base=https://box.example.net"}, {"--base", "https://box.example.net", "--dashboard", "https://console.example.com", "extra"}} {
		var out bytes.Buffer
		err := run(append([]string{"diagnostics", "preview-origins"}, args...), &out)
		if err == nil || out.Len() != 0 {
			t.Fatal("unexpected success")
		}
		assertNoDiagnosticsSecrets(t, err.Error())
	}
}

func TestPreviewDiagnosticExplainsSiteConflict(t *testing.T) {
	for _, tc := range []struct{ dashboard, base, want string }{
		{"https://console.example.com", "https://box.example.com", "same browser site"},
		{"https://console.example.com", "https://console.example.com", "same browser site"},
		{"https://console.example.com", "https://box.example.com:8443", "same browser site"},
		{"https://console.example.com", "https://box.example.net/", "without paths"},
		{"https://console.example.com", "https://co.uk", "public suffix"},
		{"https://console.github.io", "https://github.io", "one host is under the other"},
	} {
		var out bytes.Buffer
		err := previewOriginsCommand([]string{"--dashboard", tc.dashboard, "--base", tc.base}, &out)
		if err == nil || !strings.Contains(err.Error(), tc.want) || out.Len() != 0 {
			t.Errorf("%s: %v", tc.want, err)
		} else {
			assertNoDiagnosticsSecrets(t, err.Error(), tc.dashboard, tc.base)
		}
	}
}
