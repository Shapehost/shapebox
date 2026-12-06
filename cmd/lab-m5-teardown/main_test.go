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
		"installation: m5-20261204\n",
		"persistent M5 installation",
		"boot 629495c4-9033-4325-9a62-40d07e9e9bba\n",
		// The W3⁗-W5⁗ values, filled (the W6 r4 pin PR, REV_S5 step 13).
		"helper handoff /opt/agents-cloud-lab/m5-handoff-407fc408-20261204 run handoff (tool 407fc408",
		"config 19318eb4e00a769043fb72d051fc229b562c1cce21bdf706fc3907e62d9a5bd4, receipt d6c133bb19c27748607c668c7d5a0444aa18bab80ac4ad2ecea02490d5102aa2)",
		"G4 fault /opt/agents-cloud-lab/m5-g4-fault/86fe833ff113e1b14218083851ad8959 cleared (settled earlier records [], cleared)",
		"/opt/agents-cloud-lab/m5-delivery-ec0c3532-20261204",
		"ac_m5_7b62d52aa70b",
		"4ba417f76dbd9104c07deb8793d80490",
		"/opt/agents-cloud-lab/m5-install-bcc52486-20261204",
		"/opt/agents-cloud-lab/release-m3-209328d6-20261204",
		"/opt/agents-cloud-lab/release-m3-5047af9b-20261204",
		"/etc/.agents-cloud-recovery-m5-20261204",
		"mounted rw,prjquota at /var/lib/agents-cloud/m5-desktop-runtime as mount 56",
		"/var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs",
		"umount /var/lib/agents-cloud/m5-desktop-runtime (never lazy or forced)",
		"losetup -d /dev/loop0 only if its backing_file is /var/lib/agents-cloud/lab-m5-workspace-fs/workspace.xfs",
		// route-account found ssh.service inactive and created /run/sshd
		// (W2⁗, as W2″).
		"route-account ssh.service was inactive (journal directory /run/sshd; no reload)",
		"/run/sshd (tmpfs privilege-separation directory adopted by ssh.service (RuntimeDirectory))",
		"/etc/ssh/sshd_config.d/40-agents-cloud-m5-forward.conf",
		"userdel ac-m5-forward",
		"/var/lib/agents-cloud-m5-install/journal.jsonl (" + "70 lines",
		"/opt/agents-cloud-lab/m5-handoff-",
		"/opt/agents-cloud-lab/m5-g4-fault",
		// N1: the REV_S5 helper's guest console tail, archived and removed.
		"binding: helper guest console tail /var/lib/agents-cloud-helper (N1: required;",
		": /var/lib/agents-cloud-helper -> /var/lib/.agents-cloud-recovery-m5-20261204/helper-console [product_helper_runtime,exact]\n",
		"state: /opt/agents-cloud-lab/m5-teardown-20261204/state\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("allowlist output omits %q:\n%s", want, text)
		}
	}
	if n := strings.Count(text, "PENDING "); n != 0 {
		t.Fatalf("allowlist output lists %d pending values, want none (the W3⁗-W5⁗ values are filled):\n%s", n, text)
	}
	if strings.Contains(text, "-pending") {
		t.Fatalf("allowlist output names a stand-in path:\n%s", text)
	}
	for _, old := range []string{"m3-20261119", "fb235e48", "ac_m3_", "m3-desktop-runtime", "ac-m3-forward"} {
		if strings.Contains(text, old) {
			t.Fatalf("allowlist output names an M3 installation (%s)", old)
		}
	}
	// Nor the earlier M5 installs, which M-A, M-B, M-C and M-D tore down
	// (their anchors and stages are still on lab02).
	for _, old := range []string{"m5-20261120", "ac_m5_bb603515607b", "d4d897ac", "273c19d5", "release-m3-188b31a0", "release-m3-da882443", "d9784ab0",
		"m5-20261122", "ac_m5_77b353e6872a", "4f11d9de", "a2f00b25", "release-m3-49a1a075", "release-m3-a10be53c", "c0ec99dc", "d7a1d856",
		"m5-20261127", "ac_m5_4a3825f4b439", "0eabb6ed", "7a26d05b", "release-m3-3cadf7d1", "release-m3-a21b46a3", "6f5f440d", "462f4777",
		"m5-20261130", "ac_m5_fb8193ae1888", "e3165992", "784d3044", "release-m3-1931f0d5", "release-m3-98d28e2b", "aa259aac", "c1613882"} {
		if strings.Contains(text, old) {
			t.Fatalf("allowlist output names an earlier M5 install (%s)", old)
		}
	}
	if m3teardown.Selected() != m3teardown.CurrentM5 {
		t.Fatal("command did not bind the M5 installation")
	}
}

// TestPlanRefusesPendingValues: a binary built while any W3⁗-W5⁗ value is
// pending can plan nothing; the refusal comes before any host observation.
// Since the W6 r4 pin PR (REV_S5 step 13) nothing is pending, and plan goes on
// to the host (TestPayloadArgvReachesThePlanStage,
// TestBuiltCommandParsesEveryPayloadArgv).
func TestPlanRefusesPendingValues(t *testing.T) {
	m3teardown.Use(m3teardown.CurrentM5)
	if len(m3teardown.CurrentM5.M5.Pending) == 0 {
		t.Skip("pinned installation: nothing pending since the W6 r4 pin PR")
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
		// The success path's plan also takes the staged vmctl's pin (the W6
		// resume); the database decision is still refused on its own.
		err := run([]string{"plan", "--boot-id", m3teardown.BootID, "--revocation", "revoked", "--database=" + v, "--vmctl-sha256", strings.Repeat("5e", 32)}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "M5-H8") {
			t.Fatalf("--database=%q: %v", v, err)
		}
	}
}

// TestAbandonBindsTheAbandonInstallation: --abandon w5ppp-i5 binds the W5‴
// shape of the W2‴ install (the W4‴ handoff, the W3‴ stages and G4 record,
// the W5‴ rows with the transition, the staged allocation released at 02n,
// the installation boot, nothing pending); without it the command binds the
// success-path installation (the W2⁗ install), whose W3⁗-W5⁗ values are
// filled. M-A's, M-B's and
// M-C's shapes refuse.
func TestAbandonBindsTheAbandonInstallation(t *testing.T) {
	t.Cleanup(func() { m3teardown.Use(m3teardown.Current) })
	var out bytes.Buffer
	for _, old := range []string{"w3c-f4", "w5-i2", "w3pp-e4", "w3pp-e4-cold"} {
		if err := run([]string{"allowlist", "--abandon", old}, &out); err == nil || !strings.Contains(err.Error(), `"w5ppp-i5"`) {
			t.Fatalf("--abandon %s (a record) must refuse: %v", old, err)
		}
	}
	out.Reset()
	if err := run([]string{"allowlist", "--abandon", "w5ppp-i5"}, &out); err != nil {
		t.Fatal(err)
	}
	if m3teardown.Selected() != m3teardown.CurrentM5Abandon || m3teardown.CurrentM5Abandon != m3teardown.InstallM5W5pppAbandon {
		t.Fatal("--abandon did not bind the W5‴ abandon installation")
	}
	text := out.String()
	for _, want := range []string{"installation: m5-20261130\n", "ABANDON w5ppp-i5", "32e8d6cd553ac6d373f776401257c321", "85953374cbc838f3298516bfaba61ff1 transitioning",
		"8f6031a36244d5309715b25455eb6fdf", "4e17ad4dd623897b8245f42335ccc7c9", "620316c82f3392c70a8b6dadf280feee", "d9388bde974c059e78b6cc898eb0d52561a17e4a6c8916919d29dfe7c9528644",
		"ac_m5_fb8193ae1888", "boot c1613882-bc6d-4db9-8b52-352ee9565fe3", "staged pool allocation 8f6031a36244d5309715b25455eb6fdf until 02n",
		"recovery-required-abandon, status 1, only", "quarantine allowlist", "persistent-disks/8f6031a36244d5309715b25455eb6fdf/jails/firecracker/8f6031a36244d5309715b25455eb6fdf/root/checkpoint-memory.bin",
		"checkpoint-network/8f6031a36244d5309715b25455eb6fdf.request.json", "/system.slice/agents-cloud-helper.service/persistent/8f6031a36244d5309715b25455eb6fdf inode 24035",
		"/opt/agents-cloud-lab/m5-handoff-407fc408-20261130", "/opt/agents-cloud-lab/m5-delivery-ec0c3532-20261130", "moved by rename to /var/lib/agents-cloud/m5-desktop-runtime/abandoned-w5ppp-i5"} {
		if !strings.Contains(text, want) {
			t.Fatalf("allowlist lacks %q:\n%s", want, text)
		}
	}
	for _, not := range []string{"PENDING", "m5-20261120", "m5-20261122", "m5-20261127", "w3c-f4", "w5-i2", "w3pp-e4", "-pending", "live paused source VMM", "ACCEPT-LOSS", "accepted boot"} {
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

// TestAcceptedBootArguments: the accepted boot, its acceptance digest and
// the loss decision were the M-C post-reset route's inputs. The bound shape
// (M-D's w5ppp-i5) and the success path run on their pinned boot, so plan and
// apply refuse each of them, through AcceptBoot and AcceptLoss, before any
// host access; the pairing rule still holds.
func TestAcceptedBootArguments(t *testing.T) {
	t.Cleanup(func() { m3teardown.Use(m3teardown.Current) })
	const boot = "5f0e3c1a-7b2d-4e8f-9a6b-1c2d3e4f5a6b"
	acc, loss, man := strings.Repeat("4c", 32), strings.Repeat("5d", 32), strings.Repeat("a", 64)
	plan := func(extra ...string) []string {
		return append([]string{"plan", "--boot-id", boot, "--revocation", "revoked", "--database", "drop"}, extra...)
	}
	apply := func(extra ...string) []string { return append([]string{"apply", "--manifest-sha256", man}, extra...) }
	md := []string{"--abandon", "w5ppp-i5"}
	for _, c := range []struct {
		args []string
		want string
	}{
		{plan(append(md, "--accepted-boot-id", boot)...), "go together"},
		{apply(append(md, "--boot-acceptance-sha256", acc)...), "go together"},
		{plan(append(md, "--accepted-boot-id", boot, "--boot-acceptance-sha256", acc)...), "post-reset shape only"},
		{apply(append(md, "--accepted-boot-id", boot, "--boot-acceptance-sha256", acc)...), "post-reset shape only"},
		{plan("--accepted-boot-id", boot, "--boot-acceptance-sha256", acc), "post-reset shape only; the success path runs on its pinned boot 629495c4"},
		{plan(append(md, "--loss-decision-sha256", loss)...), "accept-loss route of the post-reset shape only"},
		{apply("--loss-decision-sha256", loss), "accept-loss route of the post-reset shape only"},
		{plan("--abandon", "w3pp-e4-cold", "--accepted-boot-id", boot, "--boot-acceptance-sha256", acc, "--loss-decision-sha256", loss), `--abandon must name the bound abandon shape "w5ppp-i5"`},
		{[]string{"allowlist", "--abandon", "w5ppp-i5", "--accepted-boot-id", boot, "--boot-acceptance-sha256", acc}, "allowlist does not accept --accepted-boot-id"},
		{[]string{"parent-compare", "--before", "x", "--after", "y", "--loss-decision-sha256", loss}, "parent-compare does not accept --loss-decision-sha256"},
	} {
		err := run(c.args, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%v: got %v, want %q", c.args, err, c.want)
		}
	}
}
