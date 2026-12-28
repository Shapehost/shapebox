//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const fleetGateRole = "SHAPEBOX_TEST_FLEET_GATE_ROLE"

// Run after TestFleetHolder in the same disposable CI container. Run the
// observer and helpers with the same group so procfs access needs no extra
// capabilities in the container.
func TestFleetStartGate(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_FLEET_STARTUP") != "1" {
		t.Skip("requires a disposable Linux CI container")
	}
	var fs unix.Statfs_t
	if _, err := os.Stat("/.dockerenv"); err != nil || os.Geteuid() != 0 || unix.Statfs("/run", &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
		t.Fatal("expected a disposable root Docker container with private /run tmpfs")
	}
	original, err := os.Lstat(fleetIdentityPath)
	if err != nil || original.Mode() != 0600 || original.Size() != 0 || !ownedByCurrentUser(original) {
		t.Fatal("expected existing CI identity lease", err)
	}
	role := os.Getenv(fleetGateRole)
	if role != "" && os.Getegid() != 61002 {
		t.Fatal("wrong helper group")
	}
	limits := FleetLimits{UIDBase: 200000, GIDBase: 200000, VCPUs: 1, MemoryMiB: 1024, DiskMiB: 1024}
	switch role {
	case "legacy_client":
		// An old helper only tries the canonical nonblocking flock.
		f, err := os.OpenFile(fleetIdentityPath, os.O_RDWR|unix.O_NOFOLLOW, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != unix.EWOULDBLOCK {
			t.Fatal("legacy helper entered", err)
		}
		t.Log("legacy blocked")
		return
	case "allowed", "denied", "busy":
		lease, err := fleetIdentityLock(limits)
		if role == "denied" || role == "busy" {
			want := ErrRecoveryRequired
			if role == "busy" {
				want = ErrBusy
			}
			if lease != nil || !errors.Is(err, want) {
				t.Fatal("expected gated refusal", err)
			}
			if _, err := os.Stdout.Write([]byte{'-'}); err != nil {
				t.Fatal(err)
			}
			t.Log("gate refused")
			return
		}
		if err != nil || !fleetIdentityIntact(lease, limits) {
			t.Fatal("helper failed to enter", err)
		}
		defer lease.Close()
		if _, err := os.Stdout.Write([]byte{'+'}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
			t.Fatal(err)
		}
		return
	case "":
		for _, name := range []string{"admission", "refusal", "legacy", "stale", "competitor", "contested_transfer"} {
			t.Run(name, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
				defer cancel()
				checkFleetGateProcess(t, ctx, name, "gate case complete")
			})
		}
		return
	case "admission", "refusal", "legacy", "stale", "competitor", "contested_transfer":
		runFleetGateCase(t, role, limits)
		t.Log("gate case complete")
	default:
		t.Fatal("unknown fleet start gate fixture")
	}
}

func fleetGateCommand(t *testing.T, ctx context.Context, role string) *exec.Cmd {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, exe, "-test.run=^TestFleetStartGate$")
	cmd.Env = []string{"SHAPEBOX_TEST_FLEET_STARTUP=1", fleetGateRole + "=" + role}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 0, Gid: 61002}}
	return cmd
}

func checkFleetGateProcess(t *testing.T, ctx context.Context, role, confirmation string) {
	t.Helper()
	cmd := fleetGateCommand(t, ctx, role)
	cmd.Args = append(cmd.Args, "-test.v")
	out, err := cmd.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte(confirmation)) {
		t.Fatalf("%s: %v\n%s", role, err, out)
	}
}

func runFleetGateCase(t *testing.T, name string, limits FleetLimits) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	if _, err := os.Lstat(fleetStartPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("unexpected preexisting start gate")
	}
	h, err := PinFleetHandoff(limits)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err := h.ClaimFleet(); err != nil {
		t.Fatal(err)
	}
	gate, err := h.BeginStartGate()
	if err != nil {
		t.Fatal(err)
	}
	socket, err := os.Lstat(fleetStartPath)
	if err != nil || socket.Mode()&os.ModeSocket == 0 {
		t.Fatal("missing gate socket", err)
	}
	// Only clean a failed test gate in this private tmpfs. Never remove a
	// preexisting or replaced path, or the identity lease itself.
	defer func() {
		if current, err := os.Lstat(fleetStartPath); err == nil && os.SameFile(socket, current) {
			if err := os.Remove(fleetStartPath); err != nil {
				t.Error(err)
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Error("unexpected gate replacement", err)
		}
	}()
	closed := false
	defer func() {
		if !closed {
			gate.Close()
		}
	}()
	if name == "legacy" || name == "stale" {
		if name == "legacy" {
			checkFleetGateProcess(t, ctx, "legacy_client", "legacy blocked")
			short, stop := context.WithTimeout(ctx, 200*time.Millisecond)
			defer stop()
			unexpected := func(context.Context, int) error { t.Fatal("released without handshake"); return ErrRecoveryRequired }
			deadline, _ := short.Deadline()
			if gate.Admit(short, unexpected, unexpected) == nil || time.Now().Before(deadline) {
				t.Fatal("missing helper did not time out")
			}
		}
		closed = true
		if !errors.Is(gate.Close(), ErrRecoveryRequired) || !fleetIdentityIntact(h.file, limits) {
			t.Fatal("unadmitted gate lost the installer claim")
		}
		current, err := os.Lstat(fleetStartPath)
		if err != nil || !os.SameFile(socket, current) {
			t.Fatal("unadmitted gate lost the fence")
		}
		if name == "stale" {
			if err := h.Release(); err != nil {
				t.Fatal(err)
			}
			checkFleetGateProcess(t, ctx, "denied", "gate refused")
		}
		return
	}
	// A legacy opener can still win the interval between two flocks.
	// Use a separate open file description so it conflicts even in the
	// same process. The selected child must never receive a grant.
	var rival *os.File
	role := "allowed"
	if name == "contested_transfer" {
		role = "busy"
		rival, err = os.OpenFile(fleetIdentityPath, os.O_RDWR|unix.O_NOFOLLOW, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer rival.Close()
	}
	if name == "refusal" {
		role = "denied"
	}
	cmd := fleetGateCommand(t, ctx, role)
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		input.Close()
		io.Copy(io.Discard, output)
		if err := cmd.Wait(); err != nil {
			t.Error("gate helper failed", err)
		}
	}()
	pid := cmd.Process.Pid
	before, after := 0, 0
	err = gate.Admit(ctx, func(step context.Context, peer int) error {
		before++
		if step.Err() != nil || peer != pid || !fleetIdentityIntact(h.file, limits) {
			t.Fatal("wrong peer or installer lost lease before release")
		}
		if name == "refusal" {
			return ErrRecoveryRequired
		}
		if err := h.Release(); err != nil {
			return err
		}
		if rival != nil && unix.Flock(int(rival.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
			t.Fatal("failed to inject legacy lock")
		}
		return nil
	}, func(step context.Context, peer int) error {
		after++
		if before != 1 || peer != pid || !h.HeldBy(step, pid) {
			t.Fatal("helper did not take the pinned lease")
		}
		if name == "competitor" {
			checkFleetGateProcess(t, step, "legacy_client", "legacy blocked")
		}
		return nil
	})
	closed = true
	closeErr := gate.Close()
	if name == "refusal" || rival != nil {
		var ack [1]byte
		if _, readErr := io.ReadFull(output, ack[:]); readErr != nil || ack[0] != '-' {
			t.Fatal("helper did not observe refusal", readErr)
		}
		if !errors.Is(err, ErrRecoveryRequired) || !errors.Is(closeErr, ErrRecoveryRequired) || before != 1 || after != 0 || rival == nil && !fleetIdentityIntact(h.file, limits) || rival != nil && !fleetIdentityIntact(rival, limits) {
			t.Fatal("unexpected progress or lock loss after refusal", err, closeErr)
		}
		if current, err := os.Lstat(fleetStartPath); err != nil || !os.SameFile(socket, current) {
			t.Fatal("refused transfer lost the original start gate", err)
		}
		return
	}
	if err != nil || closeErr != nil || before != 1 || after != 1 {
		t.Fatal("gate admission failed", err, closeErr)
	}
	var ack [1]byte
	if _, err := io.ReadFull(output, ack[:]); err != nil || ack[0] != '+' || !h.HeldBy(ctx, pid) {
		t.Fatal("admitted helper did not retain the lease", err)
	}
	if _, err := os.Lstat(fleetStartPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("admitted socket not removed")
	}
}
