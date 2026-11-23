package main

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/m3teardown"
)

func TestArguments(t *testing.T) {
	m3teardown.Use(m3teardown.CurrentM5)
	boot := m3teardown.BootID
	for _, args := range [][]string{
		nil,
		{"unknown"},
		{"allowlist", "--boot-id", boot},
		{"plan"},
		{"plan", "--boot-id", boot, "--revocation", "revoked"}, // M5-H8: no database default
		{"plan", "--boot-id", boot, "--database", "keep"},
		{"plan", "--boot-id", boot, "--revocation", "revoked", "--database", "keep", "--manifest-sha256", strings.Repeat("a", 64)},
		{"apply"},
		{"apply", "--manifest-sha256", strings.Repeat("a", 64), "--database", "drop"},
		{"parent-compare", "--before", "x"},
		{"allowlist", "--abandon", "w3c"},                                          // another shape name
		{"allowlist", "--abandon", ""},                                             // empty is not a name
		{"parent-compare", "--before", "x", "--after", "y", "--abandon", "w3c-f4"}, // no abandon form
		{"plan", "--boot-id", boot, "--revocation", "revoked", "--database", "drop", "--abandon", "w3c-f4 "},
	} {
		if err := run(args, &bytes.Buffer{}); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}

// TestCommandBindsTheM5Installation: whatever the package had selected, the
// r4 command tears down only the M5 installation, and the r3 command's
// installation is untouched.
func TestCommandBindsTheM5Installation(t *testing.T) {
	m3teardown.Use(m3teardown.Install20261119)
	t.Cleanup(func() { m3teardown.Use(m3teardown.Current) })
	var out bytes.Buffer
	if err := run([]string{"allowlist"}, &out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{
		"installation: m5-20261122\n",
		"persistent M5 installation",
		"PENDING W5 I-K: M5.Transition",
		// The W3′ and W4 values, filled (the first part of the W6 r4 pin PR).
		"helper handoff /opt/agents-cloud-lab/m5-handoff-407fc408-20261122 run handoff (tool 407fc408",
		"config f306d28b578e888745afc80cec54d0477ebc1b2cabfa6e446b07e792f01fe6f4, receipt 2d238627659cabab01458df4e91c9ebc2c8872ce0f50284958b514ef11ef6e31)",
		"G4 fault /opt/agents-cloud-lab/m5-g4-fault/c7fdb7962ba19753bab256c40b70fb46 cleared (settled earlier records [], cleared)",
		"/opt/agents-cloud-lab/m5-delivery-ec0c3532-20261122",
		"ac_m5_77b353e6872a",
		"4f11d9de8b85b2f0cf620a6014facd66",
		"/opt/agents-cloud-lab/m5-install-a2f00b25-20261122",
		"/opt/agents-cloud-lab/release-m3-49a1a075-20261122",
		"/opt/agents-cloud-lab/release-m3-a10be53c-20261122",
		"/etc/.agents-cloud-recovery-m5-20261122",
		"mounted rw,prjquota at /var/lib/agents-cloud/m5-desktop-runtime as mount 62",
		"/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs",
		"umount /var/lib/agents-cloud/m5-desktop-runtime (never lazy or forced)",
		"losetup -d /dev/loop1 only if its backing_file is /var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs",
		"/etc/ssh/sshd_config.d/40-agents-cloud-m5-forward.conf",
		"userdel ac-m5-forward",
		"/var/lib/agents-cloud-m5-install/journal.jsonl (" + "70 lines",
		"/opt/agents-cloud-lab/m5-handoff-",
		"/opt/agents-cloud-lab/m5-g4-fault",
		"state: /opt/agents-cloud-lab/m5-teardown-20261122/state\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("allowlist output omits %q:\n%s", want, text)
		}
	}
	if n := strings.Count(text, "PENDING "); n != 1 {
		t.Fatalf("allowlist output lists %d pending values, want only W5's counts:\n%s", n, text)
	}
	for _, old := range []string{"m3-20261119", "fb235e48", "ac_m3_", "m3-desktop-runtime", "ac-m3-forward"} {
		if strings.Contains(text, old) {
			t.Fatalf("allowlist output names an M3 installation (%s)", old)
		}
	}
	// Nor the first M5 install, which M-A tore down (its anchors and stage
	// are still on lab02).
	for _, old := range []string{"m5-20261120", "ac_m5_bb603515607b", "d4d897ac", "273c19d5", "release-m3-188b31a0", "release-m3-da882443", "d9784ab0"} {
		if strings.Contains(text, old) {
			t.Fatalf("allowlist output names the first M5 install (%s)", old)
		}
	}
	if m3teardown.Selected() != m3teardown.CurrentM5 {
		t.Fatal("command did not bind the M5 installation")
	}
}

// TestPlanRefusesPendingValues: a binary built while any W3′-W5 value is
// pending can plan nothing; the refusal comes before any host observation.
func TestPlanRefusesPendingValues(t *testing.T) {
	m3teardown.Use(m3teardown.CurrentM5)
	if len(m3teardown.CurrentM5.M5.Pending) == 0 {
		t.Skip("pinned installation")
	}
	err := run([]string{"plan", "--boot-id", m3teardown.BootID, "--revocation", "revoked", "--database", "keep"}, &bytes.Buffer{})
	want := "still pending"
	if os.Geteuid() != 0 {
		want = "root required" // the pending refusal itself is proven as root
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("plan of pending values: %v", err)
	}
}

// TestPlanRefusesAnEmptyDatabaseDecision: `--database=` counts as given for
// the flag check, but it is not a decision (M5-H8 has no default).
func TestPlanRefusesAnEmptyDatabaseDecision(t *testing.T) {
	m3teardown.Use(m3teardown.CurrentM5)
	for _, v := range []string{"", "Keep", "default"} {
		err := run([]string{"plan", "--boot-id", m3teardown.BootID, "--revocation", "revoked", "--database=" + v}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "M5-H8") {
			t.Fatalf("--database=%q: %v", v, err)
		}
	}
}

// TestAbandonBindsTheAbandonInstallation: --abandon w3c-f4 binds the W3c
// shape (no handoff, the W3c G4 record, nothing pending); without it the
// command binds the success-path installation.
func TestAbandonBindsTheAbandonInstallation(t *testing.T) {
	t.Cleanup(func() { m3teardown.Use(m3teardown.Current) })
	var out bytes.Buffer
	if err := run([]string{"allowlist", "--abandon", "w3c-f4"}, &out); err != nil {
		t.Fatal(err)
	}
	if m3teardown.Selected() != m3teardown.CurrentM5Abandon {
		t.Fatal("--abandon did not bind the abandon installation")
	}
	text := out.String()
	for _, want := range []string{"ABANDON w3c-f4", "62315312a151482320034d9fb3c8988a", "bab47c9f9ac7a9340cdb53205c7eb508", "/opt/agents-cloud-lab/m5-g4-fault/077b6672858411256e5e3d12f378115d", "abandoned-w3c-f4"} {
		if !strings.Contains(text, want) {
			t.Fatalf("allowlist lacks %q:\n%s", want, text)
		}
	}
	for _, not := range []string{"PENDING", "handoff-stage", "m5-handoff-"} {
		if strings.Contains(text, not) {
			t.Fatalf("abandon allowlist names %q", not)
		}
	}
	out.Reset()
	if err := run([]string{"allowlist"}, &out); err != nil {
		t.Fatal(err)
	}
	if m3teardown.Selected() != m3teardown.CurrentM5 || strings.Contains(out.String(), "ABANDON") {
		t.Fatal("without --abandon the command must bind the success-path installation")
	}
}
