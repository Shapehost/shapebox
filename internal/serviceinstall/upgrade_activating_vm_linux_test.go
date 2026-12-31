package serviceinstall

import (
	"context"
	"encoding/hex"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The launcher verifies the signed image, creates a disposable overlay and
// binds a new UUID and nonce to this launch. These checks prevent accidental
// reuse on an installed system. They cannot attest the hypervisor.
const activationVMMode = "disposable-ubuntu-24.04-kvm-v1"
const activationFleetVMMode = "disposable-ubuntu-24.04-kvm-fleet-v2"

// systemd 255 returns a nonzero status when no unit file matches. Require
// a known unit alongside our pattern so a failed listing never proves absence.
const activationControlUnit = "systemd-journald.service"

func activationFilesClean(out string) bool {
	line, ok := strings.CutSuffix(out, "\n")
	if !ok || strings.ContainsAny(line, "\n\r\x00") {
		return false
	}
	fields := strings.Fields(line)
	return len(fields) == 3 && fields[0] == activationControlUnit && fields[1] == "static" && fields[2] == "-"
}

func activationVMIdentity(uuid, boot, nonce, dmiUUID, bootID, serial string) bool {
	v4 := func(s string) bool {
		return bootPattern.MatchString(s) && s[14] == '4' && strings.ContainsRune("89ab", rune(s[19]))
	}
	if !v4(uuid) || !v4(boot) || uuid == boot || len(nonce) != 32 || nonce == strings.Repeat("0", 32) {
		return false
	}
	if _, err := hex.DecodeString(nonce); err != nil || strings.ToLower(nonce) != nonce {
		return false
	}
	return nonce != strings.ReplaceAll(uuid, "-", "") && nonce != strings.ReplaceAll(boot, "-", "") &&
		strings.ToLower(dmiUUID) == uuid+"\n" && bootID == boot+"\n" && serial == "sb-activation-"+nonce+"\n"
}

func TestActivationVMIdentity(t *testing.T) {
	t.Run("unit_inventory", func(t *testing.T) {
		const clean = "systemd-journald.service    static -\n"
		const installed = "shapebox.service enabled enabled\n"
		if !activationFilesClean(clean) {
			t.Fatal("rejected the sole control unit")
		}
		for _, invalid := range []string{"", "\n", clean + installed, installed + clean, installed, clean + clean, clean + "error", strings.TrimSpace(clean), "systemd-journald.service masked -\n"} {
			if activationFilesClean(invalid) {
				t.Fatal("accepted an unverified unit inventory")
			}
		}
	})
	const uuid = "caaaaaaa-bbbb-4444-8111-111111111111"
	const boot = "01234567-89ab-4cde-afed-cba987654321"
	const nonce = "abcdef0123456789abcdef0123456789"
	if !activationVMIdentity(uuid, boot, nonce, strings.ToUpper(uuid)+"\n", boot+"\n", "sb-activation-"+nonce+"\n") {
		t.Fatal("fresh virtual machine identity refused")
	}
	expected := func(u, b, n string) bool {
		return activationVMIdentity(uuid, boot, nonce, u+"\n", b+"\n", "sb-activation-"+n+"\n")
	}
	if expected(boot, boot, nonce) || expected(uuid, "11234567-89ab-4cde-afed-cba987654321", nonce) || expected(uuid, boot, "bbcdef0123456789abcdef0123456789") {
		t.Fatal("accepted a different VM, boot or nonce")
	}
	for name, values := range map[string][3]string{
		"invalid_uuid":  {"00000000-0000-0000-0000-000000000000", boot, nonce},
		"short_id":      {"", boot, nonce},
		"invalid_boot":  {uuid, "01234567-89ab-1cde-afed-cba987654321", nonce},
		"same_identity": {uuid, uuid, nonce},
		"zero_nonce":    {uuid, boot, strings.Repeat("0", 32)},
		"malformed":     {uuid, boot, strings.Repeat("g", 32)},
		"alias":         {uuid, boot, strings.ReplaceAll(uuid, "-", "")},
	} {
		t.Run(name, func(t *testing.T) {
			u, b, n := values[0], values[1], values[2]
			if activationVMIdentity(u, b, n, u+"\n", b+"\n", "sb-activation-"+n+"\n") {
				t.Fatal("accepted an invalid identity")
			}
		})
	}
}

func TestUpgradeActivatingDisposableVM(t *testing.T) {
	mode, ok := os.LookupEnv("SHAPEBOX_TEST_ACTIVATING_VM")
	if !ok {
		t.Skip("requires a fresh offline Ubuntu 24.04 KVM guest")
	}
	fleet := mode == activationFleetVMMode
	pin, supplied := os.LookupEnv("SHAPEBOX_TEST_FLEET_PEER_SHA256")
	if (!fleet && mode != activationVMMode) || fleet != supplied || (fleet && !validHash(pin)) ||
		runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getgid() != 0 || os.Getegid() != 0 {
		t.Fatal("expected an opted-in, disposable amd64 guest running as root")
	}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "HOME", "PATH", "LC_ALL", "SHAPEBOX_TEST_ACTIVATING_VM", "SHAPEBOX_TEST_VM_UUID", "SHAPEBOX_TEST_VM_BOOT_ID", "SHAPEBOX_TEST_VM_NONCE", "SHAPEBOX_TEST_FLEET_PEER_SHA256":
		default:
			t.Fatal("run the probe with a clean environment")
		}
	}
	read := func(path string) string {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("cannot inspect %s", path)
		}
		return string(raw)
	}
	if !activationVMIdentity(os.Getenv("SHAPEBOX_TEST_VM_UUID"), os.Getenv("SHAPEBOX_TEST_VM_BOOT_ID"), os.Getenv("SHAPEBOX_TEST_VM_NONCE"), read("/sys/class/dmi/id/product_uuid"), read("/proc/sys/kernel/random/boot_id"), read("/sys/class/dmi/id/product_serial")) {
		t.Fatal("VM or boot does not match the disposable launch")
	}
	release := "\n" + read("/etc/os-release")
	if read("/proc/1/comm") != "systemd\n" || !strings.Contains(release, "\nID=ubuntu\n") || !strings.Contains(release, "\nVERSION_ID=\"24.04\"\n") {
		t.Fatal("expected Ubuntu 24.04 with systemd as PID 1")
	}
	for _, ns := range []string{"mnt", "pid", "net"} {
		self, err := os.Stat("/proc/self/ns/" + ns)
		init, e := os.Stat("/proc/1/ns/" + ns)
		if err != nil || e != nil || !os.SameFile(self, init) {
			t.Fatal("unexpected namespace isolation")
		}
	}
	if devices, err := os.ReadDir("/sys/class/net"); err != nil || len(devices) != 1 || devices[0].Name() != "lo" {
		t.Fatal("expected only the loopback interface")
	}
	for _, line := range strings.Split(strings.TrimSuffix(read("/proc/self/mountinfo"), "\n"), "\n") {
		_, fs, ok := strings.Cut(line, " - ")
		kind, _, sep := strings.Cut(fs, " ")
		if !ok || !sep || kind == "" {
			t.Fatal("cannot verify mount types")
		}
		switch kind {
		case "9p", "virtiofs", "nfs", "nfs4", "cifs", "smb3", "vboxsf", "fuse.vmhgfs-fuse", "fuse.sshfs":
			t.Fatal("guest shares are forbidden")
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if out, err := command(ctx, "/usr/bin/systemd-detect-virt", "--vm"); err != nil || string(out) != "kvm\n" {
		t.Fatal("expected a disposable KVM guest")
	}
	for _, path := range []string{configRoot, releaseRoot, "/etc/shapebox", "/opt/shapebox", "/var/lib/shapebox-node", "/var/lib/shapebox", "/run/shapebox"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("installation root exists or cannot be checked")
		}
	}
	for _, base := range []string{"/run/systemd/system/", "/etc/systemd/system/", "/usr/lib/systemd/system/"} {
		for _, name := range []string{nodeUnitName, helperUnitName} {
			for _, suffix := range []string{"", ".d"} {
				if _, err := os.Lstat(base + name + suffix); !os.IsNotExist(err) {
					t.Fatal("existing unit or drop-in")
				}
			}
		}
	}
	if out, err := command(ctx, "/usr/bin/systemctl", "list-units", "--all", "--no-pager", "--no-legend", "shapebox*"); err != nil || len(out) != 0 {
		t.Fatal("existing units or unverifiable manager state")
	}
	if out, err := command(ctx, "/usr/bin/systemctl", "list-unit-files", "--all", "--no-pager", "--no-legend", "--plain", "shapebox*", activationControlUnit); err != nil || !activationFilesClean(string(out)) {
		t.Fatal("existing unit files or unverifiable control unit")
	}
	if account, err := verifyAccount(ctx); err != nil || account != requiredAccount {
		t.Fatal("temporary service identity is not provisioned")
	}
	out, err := command(ctx, "/usr/bin/passwd", "-S", accountName)
	if fields := strings.Fields(string(out)); err != nil || len(fields) < 2 || fields[0] != accountName || fields[1] != "L" {
		t.Fatal("temporary account must be locked")
	}
	t.Run("node_policy", func(t *testing.T) { probeServicePolicy(t, nodeUnitName, false) })
	t.Run("helper_activation", func(t *testing.T) { probeServicePolicy(t, helperUnitName, false) })
	t.Run("skipped_helper", func(t *testing.T) { probeServicePolicy(t, helperUnitName, true) })
	if fleet && !t.Failed() {
		t.Run("gated_notify", probeGatedNotify)
	}
}

// Use a real blocking manager job. The stand-in gate has no peer, just
// like the installer waiting for a helper that systemd did not execute.
func probeSkippedHelper(t *testing.T, ctx context.Context, name string) {
	t.Helper()
	const ctl = "/usr/bin/systemctl"
	gate := &testHelperStartGate{mode: "job", running: make(chan struct{})}
	commandOK := false
	run := func(step context.Context) error {
		close(gate.running)
		_, err := runBoundedServiceCommand(step, ctl, "--job-mode=fail", "start", name)
		commandOK = err == nil
		return err
	}
	refuse := func(context.Context, int) error {
		t.Error("unexpected peer on a skipped start")
		return ErrRecoveryRequired
	}
	if err := dispatchGatedHelper(ctx, gate, run, refuse, refuse); err != ErrRecoveryRequired ||
		!commandOK || !gate.aborted || gate.closed || ctx.Err() != nil {
		t.Fatal("skipped start did not interrupt the gate after a successful command")
	}
	raw, err := command(ctx, ctl, "show", name, "--all", "--no-pager", "--property=Id,ActiveState,SubState,MainPID,ControlPID,Job,NRestarts")
	if err != nil || !probeGroupUnpopulated(name) {
		t.Fatal("cannot verify the empty helper after the skipped job")
	}
	for _, field := range []string{"Id=" + name, "ActiveState=inactive", "SubState=dead", "MainPID=0", "ControlPID=0", "Job=", "NRestarts=0"} {
		if !hasActivationField(raw, field) {
			logActivationFields(t, raw)
			t.Fatal("skipped helper did not remain inactive")
		}
	}
}
