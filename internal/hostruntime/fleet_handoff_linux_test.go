//go:build linux

package hostruntime

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Run after TestDelegatedFleetStartup in the same disposable container.
// Its unlocked identity file must survive startup, upgrade and rollback.
func TestFleetHandoff(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_FLEET_STARTUP") != "1" {
		t.Skip("requires a disposable Linux CI container")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil || os.Geteuid() != 0 {
		t.Fatal("expected a disposable root Docker container")
	}
	limits := FleetLimits{UIDBase: 200000, GIDBase: 200000, VCPUs: 1, MemoryMiB: 1024, DiskMiB: 1024}
	original, err := os.Lstat(fleetIdentityPath)
	if err != nil || original.Mode() != 0600 || original.Size() != 0 || !ownedByCurrentUser(original) {
		t.Fatal("expected the existing empty CI fleet identity file", err)
	}

	const child = "SHAPEBOX_TEST_FLEET_HANDOFF_CONTENDER"
	const confirmed = "fleet contender refused during handoff"
	if os.Getenv(child) == "1" {
		if lease, err := fleetIdentityLock(limits); !errors.Is(err, ErrBusy) || lease != nil {
			t.Fatal("fleet acquired the handoff lock", err)
		}
		t.Log(confirmed)
		return
	}
	contend := func(t *testing.T) {
		t.Helper()
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, exe, "-test.v", "-test.run=^TestFleetHandoff$")
		cmd.Env = []string{"SHAPEBOX_TEST_FLEET_STARTUP=1", child + "=1"}
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte(confirmed)) {
			t.Fatalf("independent fleet contender: %v\n%s", err, out)
		}
	}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	start := func(t *testing.T) *os.File {
		t.Helper()
		lease, err := fleetIdentityLock(limits)
		must(t, err)
		t.Cleanup(func() { lease.Close() })
		info, err := lease.Stat()
		if err != nil || !os.SameFile(info, original) || !fleetIdentityIntact(lease, limits) {
			t.Fatal("fleet did not hold the original identity", err)
		}
		return lease
	}
	pin := func(t *testing.T) *FleetHandoff {
		t.Helper()
		h, err := PinFleetHandoff(limits)
		must(t, err)
		t.Cleanup(func() { h.Close() })
		if !h.Intact() {
			t.Fatal("invalid initial pin")
		}
		return h
	}
	poisoned := func(t *testing.T, h *FleetHandoff) {
		t.Helper()
		if h.Intact() || !errors.Is(h.ClaimFleet(), ErrRecoveryRequired) || !errors.Is(h.Release(), ErrRecoveryRequired) || !errors.Is(h.Close(), ErrRecoveryRequired) {
			t.Fatal("invalid handoff became reusable")
		}
	}

	t.Run("forward_and_rollback", func(t *testing.T) {
		old := start(t)
		h := pin(t)
		if !fleetIdentityIntact(old, limits) {
			t.Fatal("pin disturbed running source")
		}
		must(t, old.Close())
		// Transfer to the target, then repeat against the same inode when
		// rolling back to the source. Never dispatch while the pin holds it.
		for range 2 {
			must(t, h.ClaimFleet())
			copyOfPin := *h
			poisoned(t, &copyOfPin)
			contend(t)
			if !h.Intact() || !fleetIdentityIntact(h.file, limits) {
				t.Fatal("handoff lost exclusion")
			}
			must(t, h.Release())
			running := start(t)
			if !h.Intact() || !fleetIdentityIntact(running, limits) {
				t.Fatal("pin lost across dispatch")
			}
			must(t, running.Close())
		}
		must(t, h.ClaimFleet())
		must(t, h.Close())
		must(t, start(t).Close())
	})
	t.Run("busy", func(t *testing.T) {
		running := start(t)
		h := pin(t)
		if !errors.Is(h.ClaimFleet(), ErrBusy) || !fleetIdentityIntact(running, limits) {
			t.Fatal("claimed running fleet")
		}
		must(t, running.Close())
		poisoned(t, h)
	})
	t.Run("alias", func(t *testing.T) {
		h := pin(t)
		must(t, h.ClaimFleet())
		alias := fleetIdentityPath + ".handoff-alias"
		must(t, os.Link(fleetIdentityPath, alias))
		valid := h.Intact()
		other, err := PinFleetHandoff(limits)
		must(t, os.Remove(alias))
		if valid || other != nil || !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("accepted aliased file", err)
		}
		poisoned(t, h)
		must(t, start(t).Close())
	})
	t.Run("lock_loss", func(t *testing.T) {
		h := pin(t)
		must(t, h.ClaimFleet())
		must(t, unix.Flock(int(h.file.Fd()), unix.LOCK_UN))
		running := start(t)
		if h.Intact() {
			t.Fatal("accepted another owner's lock")
		}
		must(t, running.Close())
		poisoned(t, h)
	})
	t.Run("missing", func(t *testing.T) {
		// No fleet or handoff holds the fixture during this rename.
		must(t, start(t).Close())
		saved := fleetIdentityPath + ".handoff-saved"
		move := func(from, to string) error {
			return unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
		}
		must(t, move(fleetIdentityPath, saved))
		h, err := PinFleetHandoff(limits)
		_, statErr := os.Lstat(fleetIdentityPath)
		must(t, move(saved, fleetIdentityPath))
		if h != nil || !errors.Is(err, ErrRecoveryRequired) || !errors.Is(statErr, os.ErrNotExist) {
			t.Fatal("pin created a new identity", err)
		}
		must(t, start(t).Close())
	})
}
