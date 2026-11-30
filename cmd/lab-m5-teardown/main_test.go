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
		{"allowlist", "--abandon", "w5"},     // another shape name
		{"allowlist", "--abandon", ""},       // empty is not a name
		{"allowlist", "--abandon", "w3c-f4"}, // M-A's shape: a record, never bound again
		{"plan", "--boot-id", boot, "--revocation", "revoked", "--database", "drop", "--abandon", "w3c-f4"},
		{"parent-compare", "--before", "x", "--after", "y", "--abandon", "w5-i2"}, // no abandon form
		{"plan", "--boot-id", boot, "--revocation", "revoked", "--database", "drop", "--abandon", "w5-i2 "},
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
		"installation: m5-20261130\n",
		"persistent M5 installation",
		"boot c1613882-bc6d-4db9-8b52-352ee9565fe3\n",
		// Every W3‴-W5‴ value is pending (REV_S4 step 9).
		"PENDING W3‴ F.0: M5.DeliveryStage",
		"PENDING W3‴ F.2: M5.FaultCheckpoint",
		"PENDING W4‴ H.1: M5.HandoffStage",
		"PENDING W5‴ I-K: M5.Transition",
		"ac_m5_fb8193ae1888",
		"e316599210fc843bb25cb386148ce1d0",
		"/opt/agents-cloud-lab/m5-install-784d3044-20261130",
		"/opt/agents-cloud-lab/release-m3-1931f0d5-20261127",
		"/opt/agents-cloud-lab/release-m3-98d28e2b-20261127",
		"/etc/.agents-cloud-recovery-m5-20261130",
		"mounted rw,prjquota at /var/lib/agents-cloud/m5-desktop-runtime as mount 52",
		"/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs",
		"umount /var/lib/agents-cloud/m5-desktop-runtime (never lazy or forced)",
		"losetup -d /dev/loop0 only if its backing_file is /var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs",
		// route-account found ssh.service inactive and /run/sshd already
		// present (W2‴: MC-R r4's plan had made it on that boot).
		"route-account ssh.service was inactive and /run/sshd already present (no journal directory /run/sshd; no reload)",
		"/run/sshd (tmpfs privilege-separation directory route-account found already present, adopted by ssh.service (RuntimeDirectory))",
		"/etc/ssh/sshd_config.d/40-agents-cloud-m5-forward.conf",
		"userdel ac-m5-forward",
		"/var/lib/agents-cloud-m5-install/journal.jsonl (" + "69 lines",
		"/opt/agents-cloud-lab/m5-handoff-",
		"/opt/agents-cloud-lab/m5-g4-fault",
		"state: /opt/agents-cloud-lab/m5-teardown-20261130/state\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("allowlist output omits %q:\n%s", want, text)
		}
	}
	if n := strings.Count(text, "PENDING "); n != 11 {
		t.Fatalf("allowlist output lists %d pending values, want the 11 W3‴-W5‴ values:\n%s", n, text)
	}
	for _, old := range []string{"m3-20261119", "fb235e48", "ac_m3_", "m3-desktop-runtime", "ac-m3-forward"} {
		if strings.Contains(text, old) {
			t.Fatalf("allowlist output names an M3 installation (%s)", old)
		}
	}
	// Nor the earlier M5 installs, which M-A, M-B and M-C tore down (their
	// anchors and stages are still on lab02).
	for _, old := range []string{"m5-20261120", "ac_m5_bb603515607b", "d4d897ac", "273c19d5", "release-m3-188b31a0", "release-m3-da882443", "d9784ab0",
		"m5-20261122", "ac_m5_77b353e6872a", "4f11d9de", "a2f00b25", "release-m3-49a1a075", "release-m3-a10be53c", "c0ec99dc", "d7a1d856",
		"m5-20261127", "ac_m5_4a3825f4b439", "0eabb6ed", "7a26d05b", "release-m3-3cadf7d1", "release-m3-a21b46a3", "6f5f440d", "462f4777"} {
		if strings.Contains(text, old) {
			t.Fatalf("allowlist output names an earlier M5 install (%s)", old)
		}
	}
	if m3teardown.Selected() != m3teardown.CurrentM5 {
		t.Fatal("command did not bind the M5 installation")
	}
}

// TestPlanRefusesPendingValues: a binary built while any W3‴-W5‴ value is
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

// TestAbandonBindsTheAbandonInstallation: --abandon w3pp-e4-cold binds the
// W3″ shape of the W2″ install after the lab host's reset (no handoff, no
// stage, no G4 record, the W3″ rows, no live VMM, the read-only attach, the
// new boot, nothing pending); without it the command binds the success-path
// installation, which W3″-W5″ left pending. M-B's w5-i2 and M-C's own
// pre-reset w3pp-e4 refuse.
func TestAbandonBindsTheAbandonInstallation(t *testing.T) {
	t.Cleanup(func() { m3teardown.Use(m3teardown.Current) })
	var out bytes.Buffer
	for _, old := range []string{"w5-i2", "w3pp-e4"} {
		if err := run([]string{"allowlist", "--abandon", old}, &out); err == nil || !strings.Contains(err.Error(), `"w3pp-e4-cold"`) {
			t.Fatalf("--abandon %s (a record) must refuse: %v", old, err)
		}
	}
	out.Reset()
	if err := run([]string{"allowlist", "--abandon", "w3pp-e4-cold"}, &out); err != nil {
		t.Fatal(err)
	}
	if m3teardown.Selected() != m3teardown.CurrentM5Abandon || m3teardown.CurrentM5Abandon != m3teardown.InstallM5W3ppColdAbandon {
		t.Fatal("--abandon did not bind the post-reset W3″ abandon installation")
	}
	text := out.String()
	for _, want := range []string{"installation: m5-20261127\n", "ABANDON w3pp-e4-cold", "18e165293dc108eebe67b43ae7f0e966", "1189de3d0c794ec624593da772dc2cd2 suspending",
		"7faf37bd7b187cfb0e5e26c2032c681f", "833f57058976630f998b5fa73aa01e71", "ac_m5_4a3825f4b439", "no G4 fault record, delivery or handoff stage", "removed unread (accept-loss route)",
		"boot <the coordinator-accepted boot> (installed on boot 462f4777-1321-45d4-9d3e-eb7388c580bf; post-reset form)", "none given yet", "ACCEPT-LOSS route",
		"--loss-decision-sha256; none given yet", "NO losetup, mount or log check", "no network-recover", "no 02q", "09a-lab-fs-archive: NOT ARCHIVED", "09b-lab-fs-unmount and 09c-loop-detach: none",
		"runtime residue check", "the accept-loss route removes the image unattached"} {
		if !strings.Contains(text, want) {
			t.Fatalf("allowlist lacks %q:\n%s", want, text)
		}
	}
	for _, not := range []string{"PENDING", "m5-20261120", "m5-20261122", "w3c-f4", "w5-i2", "handoff-stage", "delivery-stage", "g4-fault\n", "-pending", "pid 5890",
		"live paused source VMM", "moved by rename", "node network-recover --config", "ro,norecovery", "losetup --find", "losetup -d", "copy the settled lab filesystem", "umount "} {
		if strings.Contains(text, not) {
			t.Fatalf("abandon allowlist names %q", not)
		}
	}
	out.Reset()
	if err := run([]string{"allowlist"}, &out); err != nil {
		t.Fatal(err)
	}
	if m3teardown.Selected() != m3teardown.CurrentM5 || strings.Contains(out.String(), "ABANDON") || strings.Contains(out.String(), "a185ab02") {
		t.Fatal("without --abandon the command must bind the success-path installation")
	}
}

// TestAcceptedBootArguments: the accepted boot and its acceptance digest are
// inputs of plan and apply of the post-reset shape only, both together, and
// AcceptBoot's refusals reach the command before any host access.
func TestAcceptedBootArguments(t *testing.T) {
	t.Cleanup(func() { m3teardown.Use(m3teardown.Current) })
	const boot, other = "5f0e3c1a-7b2d-4e8f-9a6b-1c2d3e4f5a6b", "c1613882-bc6d-4db9-8b52-352ee9565fe3"
	acc := strings.Repeat("4c", 32)
	man := strings.Repeat("a", 64)
	plan := func(extra ...string) []string {
		return append([]string{"plan", "--boot-id", boot, "--revocation", "revoked", "--database", "drop"}, extra...)
	}
	apply := func(extra ...string) []string { return append([]string{"apply", "--manifest-sha256", man}, extra...) }
	loss := strings.Repeat("5d", 32)
	cold := []string{"--abandon", "w3pp-e4-cold"}
	for _, c := range []struct {
		args []string
		want string
	}{
		{plan(cold...), "plan requires --accepted-boot-id"},
		{apply(cold...), "apply requires --accepted-boot-id"},
		{plan(append(cold, "--accepted-boot-id", boot)...), "go together"},
		{plan(append(cold, "--boot-acceptance-sha256", acc)...), "go together"},
		{apply(append(cold, "--accepted-boot-id", boot)...), "go together"},
		// The success path and the records run on their pinned boots.
		{plan("--accepted-boot-id", boot, "--boot-acceptance-sha256", acc), "post-reset shape only; the success path runs on its pinned boot 462f4777"},
		{apply("--accepted-boot-id", boot, "--boot-acceptance-sha256", acc), "post-reset shape only"},
		{plan("--abandon", "w3pp-e4", "--accepted-boot-id", boot, "--boot-acceptance-sha256", acc), `--abandon must name the bound abandon shape "w3pp-e4-cold"`},
		{plan("--abandon", "w5-i2", "--accepted-boot-id", boot, "--boot-acceptance-sha256", acc), `--abandon must name the bound abandon shape "w3pp-e4-cold"`},
		{plan("--abandon", "w3c-f4", "--accepted-boot-id", boot, "--boot-acceptance-sha256", acc), `--abandon must name the bound abandon shape "w3pp-e4-cold"`},
		{[]string{"allowlist", "--abandon", "w3pp-e4-cold", "--accepted-boot-id", boot, "--boot-acceptance-sha256", acc}, "allowlist does not accept --accepted-boot-id"},
		{[]string{"parent-compare", "--before", "x", "--after", "y", "--accepted-boot-id", boot, "--boot-acceptance-sha256", acc}, "parent-compare does not accept --accepted-boot-id"},
		{plan(append(cold, "--accepted-boot-id", "a185ab02-cb3d-4dd0-a176-66f6d902332f", "--boot-acceptance-sha256", acc)...), "retired lab02 boot"},
		{apply(append(cold, "--accepted-boot-id", "462f4777-1321-45d4-9d3e-eb7388c580bf", "--boot-acceptance-sha256", acc)...), "retired lab02 boot"},
		{plan(append(cold, "--accepted-boot-id", "d7a1d856-0f6c-4926-9782-064907e41b68", "--boot-acceptance-sha256", acc)...), "retired lab02 boot"},
		{plan(append(cold, "--accepted-boot-id", strings.ToUpper(other), "--boot-acceptance-sha256", acc)...), "not a canonical boot UUID"},
		{plan(append(cold, "--accepted-boot-id", "", "--boot-acceptance-sha256", acc)...), "not a canonical boot UUID"},
		{plan(append(cold, "--accepted-boot-id", other, "--boot-acceptance-sha256", "")...), "64 lowercase hex digits"},
		{apply(append(cold, "--accepted-boot-id", other, "--boot-acceptance-sha256", acc[:62])...), "64 lowercase hex digits"},
		// The accept-loss route's decision digest: required for plan and
		// apply of the bound shape, refused everywhere else.
		{plan(append(cold, "--accepted-boot-id", other, "--boot-acceptance-sha256", acc)...), "plan requires --loss-decision-sha256"},
		{apply(append(cold, "--accepted-boot-id", other, "--boot-acceptance-sha256", acc)...), "apply requires --loss-decision-sha256"},
		{plan(append(cold, "--accepted-boot-id", other, "--boot-acceptance-sha256", acc, "--loss-decision-sha256", loss[:63])...), "64 lowercase hex digits"},
		{plan(append(cold, "--accepted-boot-id", other, "--boot-acceptance-sha256", acc, "--loss-decision-sha256", strings.ToUpper(loss))...), "64 lowercase hex digits"},
		{plan("--loss-decision-sha256", loss), "accept-loss route of the post-reset shape only; the success path"},
		{apply("--loss-decision-sha256", loss), "accept-loss route of the post-reset shape only"},
		{plan("--abandon", "w3pp-e4", "--loss-decision-sha256", loss), `--abandon must name the bound abandon shape "w3pp-e4-cold"`},
		{[]string{"allowlist", "--abandon", "w3pp-e4-cold", "--loss-decision-sha256", loss}, "allowlist does not accept --loss-decision-sha256"},
		{[]string{"parent-compare", "--before", "x", "--after", "y", "--loss-decision-sha256", loss}, "parent-compare does not accept --loss-decision-sha256"},
	} {
		err := run(c.args, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%v: got %v, want %q", c.args, err, c.want)
		}
	}
}
