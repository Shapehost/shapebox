package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/d03teardown"
)

func TestArgumentsAreExact(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"unknown"},
		{"allowlist", "--boot-id", d03teardown.BootID},
		{"plan"},
		{"plan", "--boot-id", d03teardown.BootID, "--manifest-sha256", strings.Repeat("a", 64)},
		{"apply"},
		{"apply", "--manifest-sha256", strings.Repeat("a", 64), "--boot-id", d03teardown.BootID},
		{"parent-compare", "--before", "x"},
		{"allowlist", "extra"},
	} {
		var out strings.Builder
		if err := run(args, &out); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestAllowlistNeedsNoHost(t *testing.T) {
	var out strings.Builder
	if err := run([]string{"allowlist"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), d03teardown.WorkDir+" -> ") || !strings.Contains(out.String(), "network-recover --config "+d03teardown.NetworkConfig) {
		t.Fatal(out.String())
	}
}

func TestParentCompareCommand(t *testing.T) {
	dir := t.TempDir()
	obs := `{"observed_at":"%s","containers":["a x"],"services":["ssh.service"],"firewall_sha256":"` + strings.Repeat("1", 64) + `","firewall_normalization":"v1","vm_uuid":"` + d03teardown.ParentQuarantinedVMUUID + `"}`
	b, a := filepath.Join(dir, "b.json"), filepath.Join(dir, "a.json")
	os.WriteFile(b, []byte(strings.Replace(obs, "%s", "2026-11-17T16:00:00Z", 1)), 0o600)
	os.WriteFile(a, []byte(strings.Replace(obs, "%s", "2026-11-17T17:00:00Z", 1)), 0o600)
	var out strings.Builder
	if err := run([]string{"parent-compare", "--before", b, "--after", a}, &out); err != nil || !strings.Contains(out.String(), `"equal_except_observed_at":true`) {
		t.Fatal(err, out.String())
	}
	os.WriteFile(a, []byte(strings.Replace(strings.Replace(obs, "%s", "2026-11-17T17:00:00Z", 1), "a x", "b y", 1)), 0o600)
	out.Reset()
	if err := run([]string{"parent-compare", "--before", b, "--after", a}, &out); err == nil {
		t.Fatal("changed parent accepted")
	}
}
