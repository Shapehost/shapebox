package main

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"
)

func revocationVMIdentity(nonce, boot, product, bootID string) bool {
	return regexp.MustCompile("^[0-9a-f]{32}$").MatchString(nonce) &&
		nonce != strings.Repeat("0", 32) &&
		regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$").MatchString(boot) &&
		nonce != strings.ReplaceAll(boot, "-", "") &&
		product == "sb-revoke-"+nonce+"\n" && bootID == boot+"\n"
}

func TestRevocationVMIdentity(t *testing.T) {
	const nonce = "e9ffb986d7368efae4f95b7086222307"
	const boot = "01234567-89ab-4cde-afed-cba987654321"
	identity := func(n, b string) bool {
		return revocationVMIdentity(n, b, "sb-revoke-"+n+"\n", b+"\n")
	}
	if !identity(nonce, boot) || identity("", boot) || identity(strings.ToUpper(nonce), boot) ||
		identity(strings.Repeat("0", 32), boot) || identity(nonce, "other") || identity(strings.ReplaceAll(boot, "-", ""), boot) ||
		revocationVMIdentity(nonce, boot, "sb-revoke-"+nonce+"\n", "another boot\n") ||
		revocationVMIdentity(nonce, boot, "another guest\n", boot+"\n") {
		t.Fatal("incorrect guest identity decision")
	}
}

// The launcher verifies the signed image, binary hashes and locked test
// user. The opt-in and launch-specific checks guard against accidental use
// of sudo and transient units on a developer machine or an installed node.
func TestRevokedAgentDisposableVM(t *testing.T) {
	mode, present := os.LookupEnv("SHAPEBOX_TEST_REVOCATION_VM")
	if !present {
		t.Skip("requires an offline disposable Ubuntu 24.04 KVM guest")
	}
	if mode != "disposable-ubuntu-24.04-kvm-v1" || runtime.GOARCH != "amd64" ||
		os.Getuid() == 0 || os.Getuid() != os.Geteuid() || os.Getgid() == 0 || os.Getgid() != os.Getegid() {
		t.Fatal("expected an unprivileged disposable guest user")
	}
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		switch key {
		case "HOME", "PATH", "LC_ALL", "TMPDIR", "SHAPEBOX_TEST_REVOCATION_VM", "SHAPEBOX_TEST_VM_NONCE", "SHAPEBOX_TEST_VM_BOOT_ID":
		default:
			t.Fatal("run the VM probe with an empty environment and only the documented variables")
		}
	}
	read := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("cannot inspect %s", path)
		}
		return string(data)
	}
	if !revocationVMIdentity(os.Getenv("SHAPEBOX_TEST_VM_NONCE"), os.Getenv("SHAPEBOX_TEST_VM_BOOT_ID"),
		read("/sys/class/dmi/id/product_name"), read("/proc/sys/kernel/random/boot_id")) {
		t.Fatal("the guest or boot does not match the launch")
	}
	release := "\n" + read("/etc/os-release")
	if read("/proc/1/comm") != "systemd\n" || !strings.Contains(release, "\nID=ubuntu\n") ||
		!strings.Contains(release, "\nVERSION_ID=\"24.04\"\n") {
		t.Fatal("expected Ubuntu 24.04 with systemd as PID 1")
	}
	if devices, err := os.ReadDir("/sys/class/net"); err != nil || len(devices) != 1 || devices[0].Name() != "lo" {
		t.Fatal("expected a guest with only loopback")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "/usr/bin/systemd-detect-virt", "--vm").CombinedOutput(); err != nil || string(out) != "kvm\n" {
		t.Fatal("expected a KVM guest")
	}
	for _, path := range []string{"/etc/shapebox", "/etc/shapebox-services", "/opt/shapebox", "/opt/shapebox-services", "/var/lib/shapebox", "/var/lib/shapebox-node", "/run/shapebox"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("existing or unreadable installation path")
		}
	}
	list := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "/usr/bin/systemctl", args...).CombinedOutput()
		if err != nil {
			t.Fatal("cannot verify the service inventory")
		}
		return string(out)
	}
	// systemd 255 returns an error when list-unit-files has no matches.
	// Check a known control unit alongside the Shapebox pattern.
	files := list("list-unit-files", "--plain", "--all", "--no-legend", "--no-pager", "shapebox*", "systemd-journald.service")
	if strings.Count(files, "\n") != 1 || !strings.HasSuffix(files, "\n") ||
		strings.Join(strings.Fields(files), " ") != "systemd-journald.service static -" ||
		list("list-units", "--all", "--no-legend", "--no-pager", "shapebox*") != "" {
		t.Fatal("existing Shapebox unit or unexpected control unit")
	}
	checkRevokedAgentSystemd(t)
}
