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
		"installation: m5-20261120\n",
		"persistent M5 installation",
		"PENDING W3c F.2: M5.FaultCheckpoint",
		"PENDING W5 I-K: M5.Transition",
		"ac_m5_bb603515607b",
		"d4d897aca240313ebe2c3c7a0cba4947",
		"/opt/agents-cloud-lab/m5-install-273c19d5-20261121",
		"mounted rw,prjquota at /var/lib/agents-cloud/m5-desktop-runtime as mount 62",
		"/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs",
		"umount /var/lib/agents-cloud/m5-desktop-runtime (never lazy or forced)",
		"losetup -d /dev/loop1 only if its backing_file is /var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs",
		"/etc/ssh/sshd_config.d/40-agents-cloud-m5-forward.conf",
		"userdel ac-m5-forward",
		"/var/lib/agents-cloud-m5-install/journal.jsonl (" + "70 lines",
		"/opt/agents-cloud-lab/m5-handoff-",
		"/opt/agents-cloud-lab/m5-g4-fault",
		"state: /opt/agents-cloud-lab/m5-teardown-20261120/state\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("allowlist output omits %q:\n%s", want, text)
		}
	}
	for _, old := range []string{"m3-20261119", "fb235e48", "ac_m3_", "m3-desktop-runtime", "ac-m3-forward"} {
		if strings.Contains(text, old) {
			t.Fatalf("allowlist output names an M3 installation (%s)", old)
		}
	}
	if m3teardown.Selected() != m3teardown.CurrentM5 {
		t.Fatal("command did not bind the M5 installation")
	}
}

// TestPlanRefusesPendingValues: a binary built while any W3c-W5 value is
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
