package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/m3teardown"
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

// TestCommandBindsTheFreshInstallation: whatever the package had selected,
// the command tears down only the 19 November installation (revision r3).
func TestCommandBindsTheFreshInstallation(t *testing.T) {
	m3teardown.Use(m3teardown.Install20261118)
	t.Cleanup(func() { m3teardown.Use(m3teardown.Current) })
	var out bytes.Buffer
	if err := run([]string{"allowlist"}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"installation: m3-20261119\n",
		"node fb235e48527d8c1a2f7c2796216921b7 pool lab",
		"database ac_m3_dcaab8a3b8ff (role ac_m3_0efe0a077c80)",
		"/opt/agents-cloud-lab/m3-install-f18bcf15-20261119 sha256 f18bcf15d4b5e99285828905e0e8aeb5ee35e16f96de31422f8275d7bf0188ee",
		"state: /opt/agents-cloud-lab/m3-teardown-20261119/state\n",
		"/etc/.agents-cloud-recovery-m3-20261119",
		"ssh.service was active and reloaded",
		"relay_project_percent 50",
		"/opt/agents-cloud-lab/release-m3-85718976-20261119 /var/lib/agents-cloud/desktop-images/candidate-tdhzf2wX",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("allowlist output omits %q:\n%s", want, text)
		}
	}
	for _, old := range []string{"a29b9f46", "fc288b41952c", "6754ca3c", "m3-20261118", "f0544afa"} {
		if strings.Contains(text, old) {
			t.Fatalf("allowlist output names the 18 November installation (%s)", old)
		}
	}
	if m3teardown.Selected() != m3teardown.Install20261119 {
		t.Fatal("command did not bind the current installation")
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
