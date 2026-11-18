package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/m3teardown"
)

func TestArguments(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"unknown"},
		{"allowlist", "--boot-id", m3teardown.BootID},
		{"plan"},
		{"plan", "--boot-id", m3teardown.BootID},
		{"plan", "--revocation", "revoked"},
		{"plan", "--boot-id", m3teardown.BootID, "--revocation", "revoked", "--manifest-sha256", strings.Repeat("a", 64)},
		{"apply"},
		{"apply", "--manifest-sha256", strings.Repeat("a", 64), "--database", "drop"},
		{"apply", "--manifest-sha256", strings.Repeat("a", 64), "extra"},
		{"parent-compare", "--before", "x"},
	} {
		if err := run(args, &bytes.Buffer{}); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

func TestAllowlistIsStatic(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"allowlist"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{m3teardown.BootID, m3teardown.SSHDFragment, m3teardown.DatabaseName, "userdel agents-cloud-cp", m3teardown.StateDir} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("allowlist output omits %s", want)
		}
	}
}

func TestParentCompare(t *testing.T) {
	dir := t.TempDir()
	obs := func(at string) string {
		return `{"observed_at":"` + at + `","containers":["a"],"services":["libvirtd.service"],"firewall_sha256":"` + strings.Repeat("f", 64) + `","firewall_normalization":"v1","vm_uuid":"` + m3teardown.ParentQuarantinedVMUUID + `"}`
	}
	b, a := filepath.Join(dir, "b.json"), filepath.Join(dir, "a.json")
	os.WriteFile(b, []byte(obs("2026-11-18T10:00:00Z")), 0o600)
	os.WriteFile(a, []byte(obs("2026-11-18T11:00:00Z")), 0o600)
	var out bytes.Buffer
	if err := run([]string{"parent-compare", "--before", b, "--after", a}, &out); err != nil || !strings.Contains(out.String(), `"equal_except_observed_at":true`) {
		t.Fatal(out.String(), err)
	}
	if err := run([]string{"parent-compare", "--before", a, "--after", b}, &bytes.Buffer{}); err == nil {
		t.Fatal("earlier after accepted")
	}
}
