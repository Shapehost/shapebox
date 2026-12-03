//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ccycv/agents-cloud/internal/vmm/firecracker"
)

// Real-Firecracker evidence for S0(a) and S0(b) of
// docs/design/checkpoint-post-pause-recovery.md. It needs KVM and three
// artifacts, named by environment variables:
//
//	AGENTS_CLOUD_FC_PIN_FIRECRACKER  the Firecracker binary (must be the pinned one)
//	AGENTS_CLOUD_FC_PIN_KERNEL       an uncompressed guest kernel (vmlinux)
//	AGENTS_CLOUD_FC_PIN_ROOTFS       an ext4 root filesystem image
//
// Without them, or without /dev/kvm, it skips. A binary other than the pinned
// release fails: the evidence is for that exact binary.
const (
	fcPinBinaryEnv = "AGENTS_CLOUD_FC_PIN_FIRECRACKER"
	fcPinKernelEnv = "AGENTS_CLOUD_FC_PIN_KERNEL"
	fcPinRootFSEnv = "AGENTS_CLOUD_FC_PIN_ROOTFS"
)

// fcSnapshotDone is the VMM thread's log line, written before the
// CreateSnapshot action returns (rpc_interface.rs create_snapshot).
const fcSnapshotDone = "'create full snapshot' VMM action took"

// TestFirecrackerInspectWaitsForCutSnapshot boots a 1 GiB guest, pauses it,
// cuts PUT /snapshot/create on the client side after 1 ms, and sends Inspect
// on a new connection. It proves, for the pinned binary on that host:
//
//   - (a) Inspect answers only after the VMM finished the snapshot: the VMM's
//     completion line was absent at the cut and present when Inspect
//     answered, the memory file then had the full guest size, and neither
//     output changed afterwards;
//   - (b) Paused → Resumed after the cut snapshot, and again after a
//     completed one, keeps the same PID and start time, with the guest
//     Running.
//
// It does not prove (c), that a lab fault holds a snapshot past the 30 s
// grant (owner question Q3).
func TestFirecrackerInspectWaitsForCutSnapshot(t *testing.T) {
	pin := readFirecrackerAPISerializationPin(t)
	bin, kernel, rootfs := os.Getenv(fcPinBinaryEnv), os.Getenv(fcPinKernelEnv), os.Getenv(fcPinRootFSEnv)
	if bin == "" || kernel == "" || rootfs == "" || !filepath.IsAbs(kernel) || !filepath.IsAbs(rootfs) {
		t.Skipf("real-Firecracker S0 pin: set %s, %s and %s (absolute paths) on a KVM host", fcPinBinaryEnv, fcPinKernelEnv, fcPinRootFSEnv)
	}
	if f, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0); err != nil {
		t.Skipf("real-Firecracker S0 pin: /dev/kvm unavailable: %v", err)
	} else {
		f.Close()
	}
	raw, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != pin.FirecrackerBinarySHA256 {
		t.Fatalf("Firecracker binary %s is not the pinned release (%s): the serialization evidence is per binary; re-pin it", got, pin.FirecrackerBinarySHA256)
	}
	version, err := exec.Command(bin, "--version").Output()
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(version)), "Firecracker v"+pin.FirecrackerVersion) {
		t.Fatalf("Firecracker --version %q, %v; want v%s", version, err, pin.FirecrackerVersion)
	}

	dir := t.TempDir()
	sock, logPath := filepath.Join(dir, "api.sock"), filepath.Join(dir, "firecracker.log")
	if err = os.WriteFile(logPath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	vmm := exec.Command(bin, "--api-sock", sock, "--log-path", logPath, "--level", "Info")
	vmm.Stdout, vmm.Stderr = io.Discard, io.Discard
	vmm.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err = vmm.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { vmm.Process.Kill(); vmm.Wait() })
	for i := 0; i < 100; i++ {
		if _, err = os.Stat(sock); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	client, err := firecracker.New(sock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	const memMiB = 1024
	step := func(name string, e error) {
		t.Helper()
		if e != nil {
			t.Fatalf("%s: %v", name, e)
		}
	}
	step("machine", client.ConfigureMachine(ctx, firecracker.MachineConfig{VCPUCount: 1, MemSizeMiB: memMiB}))
	step("boot", client.ConfigureBoot(ctx, firecracker.BootSource{KernelImagePath: kernel, BootArgs: "console=ttyS0 reboot=k panic=1 pci=off"}))
	step("rootfs", client.ConfigureDrive(ctx, firecracker.Drive{DriveID: "rootfs", PathOnHost: rootfs, IsRootDevice: true, IsReadOnly: true}))
	step("start", client.Start(ctx))
	time.Sleep(2 * time.Second)
	pid := vmm.Process.Pid
	startTicks := func() string {
		t.Helper()
		stat, e := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
		if e != nil {
			t.Fatal(e)
		}
		fields := strings.Fields(string(stat[bytes.LastIndexByte(stat, ')')+1:]))
		return fields[19] // field 22, starttime
	}
	started := startTicks()
	inspect := func(want string) {
		t.Helper()
		long, e := firecracker.New(sock, 2*time.Minute)
		step("inspect client", e)
		defer long.Close()
		v, e := long.Inspect(ctx)
		if e != nil || v.State != want || v.VMMVersion != pin.FirecrackerVersion {
			t.Fatalf("inspect %+v, %v; want %s on %s", v, e, want, pin.FirecrackerVersion)
		}
	}
	logged := func() bool {
		b, e := os.ReadFile(logPath)
		if e != nil {
			t.Fatal(e)
		}
		return bytes.Contains(b, []byte(fcSnapshotDone))
	}

	// (a) Cut snapshot create, then Inspect.
	step("pause", client.Pause(ctx))
	mem, state := filepath.Join(dir, "memory.bin"), filepath.Join(dir, "state.bin")
	cut, cancel := context.WithTimeout(ctx, time.Millisecond)
	if e := client.CreateFullSnapshot(cut, firecracker.SnapshotPaths{MemoryPath: mem, StatePath: state}); e == nil {
		t.Fatal("snapshot create was not cut")
	}
	cancel()
	client.Close()
	if logged() {
		t.Fatal("inconclusive: the snapshot finished before the client cut; raise the guest memory or use slower storage")
	}
	inspect("Paused")
	if !logged() {
		t.Fatal("Inspect answered before the VMM finished the cut snapshot create: the serialization assumption does not hold")
	}
	before := []os.FileInfo{}
	for _, p := range []string{mem, state} {
		st, e := os.Stat(p)
		step("stat output", e)
		before = append(before, st)
	}
	if before[0].Size() != memMiB<<20 || before[1].Size() <= 0 {
		t.Fatalf("outputs after Inspect: memory %d, state %d bytes", before[0].Size(), before[1].Size())
	}
	time.Sleep(time.Second)
	for i, p := range []string{mem, state} {
		st, e := os.Stat(p)
		step("restat output", e)
		if st.Size() != before[i].Size() || !st.ModTime().Equal(before[i].ModTime()) {
			t.Fatalf("%s changed after Inspect answered", p)
		}
	}

	// (b) Resume after the cut snapshot, then after a completed one.
	client, err = firecracker.New(sock, 2*time.Second)
	step("client", err)
	defer client.Close()
	step("resume after cut", client.Resume(ctx))
	inspect("Running")
	if startTicks() != started || vmm.ProcessState != nil {
		t.Fatal("resume after the cut snapshot replaced the VMM")
	}
	time.Sleep(time.Second)
	step("pause again", client.Pause(ctx))
	long, err := firecracker.New(sock, 2*time.Minute)
	step("snapshot client", err)
	step("completed snapshot", long.CreateFullSnapshot(ctx, firecracker.SnapshotPaths{MemoryPath: filepath.Join(dir, "memory2.bin"), StatePath: filepath.Join(dir, "state2.bin")}))
	long.Close()
	step("resume after completed", client.Resume(ctx))
	inspect("Running")
	if startTicks() != started {
		t.Fatal("resume after the completed snapshot replaced the VMM")
	}
}
