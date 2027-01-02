//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func rebootFleetTestLimits() FleetLimits {
	return FleetLimits{UIDBase: 200000, GIDBase: 200000, VCPUs: 1, MemoryMiB: 1024, DiskMiB: 1024}
}

func rebootFleetTestBoots(t *testing.T) (string, string) {
	t.Helper()
	boot, err := unspawnedBootID()
	if err != nil || !bootIDPattern.MatchString(boot) {
		t.Fatal("read current Linux boot", err)
	}
	old := "01234567-89ab-cdef-0123-456789abcdef"
	if boot == old {
		old = "11234567-89ab-cdef-0123-456789abcdef"
	}
	return old, boot
}

// Ordinary tests never invoke lease creation or modify /run.
func TestRebootFleetPrecondition(t *testing.T) {
	old, boot := rebootFleetTestBoots(t)
	for _, name := range []string{"valid", "nil_context", "unbounded", "canceled", "expired", "limits", "same_boot", "invalid_old", "zero_old", "invalid_current", "other_current", "nil_guard", "guard_refused", "guard_canceled"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			limits, previous, current := rebootFleetTestLimits(), old, boot
			calls := 0
			check := func(context.Context) error {
				calls++
				if name == "guard_canceled" {
					cancel()
				}
				if name == "guard_refused" {
					return ErrRecoveryRequired
				}
				return nil
			}
			switch name {
			case "nil_context":
				ctx = nil
			case "unbounded":
				ctx = context.Background()
			case "canceled":
				cancel()
			case "expired":
				var end context.CancelFunc
				ctx, end = context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
				defer end()
			case "limits":
				limits.UIDBase = 0
			case "same_boot":
				previous = current
			case "invalid_old":
				previous = "unknown"
			case "zero_old":
				previous = "00000000-0000-0000-0000-000000000000"
			case "invalid_current":
				current = "unknown"
			case "other_current":
				previous, current = current, previous
			case "nil_guard":
				check = nil
			}
			got := rebootFleetReady(ctx, limits, previous, current, check)
			wantCalls := 0
			if name == "valid" || name == "guard_refused" || name == "guard_canceled" {
				wantCalls = 1
			}
			if got != (name == "valid") || calls != wantCalls {
				t.Fatalf("accepted=%v guard calls=%d, want accepted=%v calls=%d", got, calls, name == "valid", wantCalls)
			}
		})
	}
}

// Each selected case needs a new disposable root container with a private
// /run tmpfs. Leave all lease names for container teardown, never unlink them.
func TestRebootFleetIsolated(t *testing.T) {
	which := os.Getenv("SHAPEBOX_TEST_REBOOT_FLEET")
	if which == "" {
		t.Skip("requires an explicitly selected disposable Linux container case")
	}
	switch which {
	case "success", "lost_guard", "canceled_guard", "aliased_guard", "preexisting", "preexisting_symlink", "preexisting_directory":
	default:
		t.Fatal("unknown disposable reboot fleet case")
	}
	var fs unix.Statfs_t
	if _, err := os.Stat("/.dockerenv"); err != nil || os.Geteuid() != 0 || os.Getegid() != 0 ||
		unix.Statfs("/run", &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
		t.Fatal("requires a root Docker container with private /run tmpfs")
	}
	if _, err := os.Lstat(fleetIdentityPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("requires absent fleet lease", err)
	}
	if !(fleetStartStamp{}).current() {
		t.Fatal("requires absent fleet start gate")
	}
	preexisting := which == "preexisting" || which == "preexisting_symlink" || which == "preexisting_directory"
	var original os.FileInfo
	if preexisting {
		var err error
		switch which {
		case "preexisting":
			var file *os.File
			file, err = os.OpenFile(fleetIdentityPath, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
			if err == nil {
				err = file.Close()
			}
		case "preexisting_symlink":
			err = os.Symlink("/run/reboot-fleet-missing", fleetIdentityPath)
		case "preexisting_directory":
			err = os.Mkdir(fleetIdentityPath, 0700)
		}
		if err != nil {
			t.Fatal(err)
		}
		original, err = os.Lstat(fleetIdentityPath)
		if err != nil {
			t.Fatal(err)
		}
	}
	old, boot := rebootFleetTestBoots(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	calls := 0
	check := func(context.Context) error {
		calls++
		if calls == 1 {
			return nil
		}
		// A separate open description must contend even inside the final
		// authority check, before the constructor returns its handle.
		f, err := os.OpenFile(fleetIdentityPath, os.O_RDONLY|unix.O_NOFOLLOW, 0)
		if err != nil {
			t.Fatal(err)
		}
		err = unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if f.Close() != nil || !errors.Is(err, unix.EWOULDBLOCK) {
			t.Fatal("final guard lacked exclusive lease", err)
		}
		switch which {
		case "lost_guard":
			return ErrRecoveryRequired
		case "canceled_guard":
			cancel()
		case "aliased_guard":
			if err := os.Link(fleetIdentityPath, fleetIdentityPath+".reboot-test-alias"); err != nil {
				t.Fatal(err)
			}
		}
		return nil
	}
	h, err := ClaimRebootFleet(ctx, rebootFleetTestLimits(), old, boot, check)
	wantCalls := 2
	if preexisting {
		wantCalls = 1
	}
	if calls != wantCalls {
		t.Fatalf("guard called %d times, want %d", calls, wantCalls)
	}
	if which == "success" {
		if err != nil || h == nil || !h.held || !h.Intact() || !fleetIdentityIntact(h.file, rebootFleetTestLimits()) {
			t.Fatal("fresh claim failed", err)
		}
		copyOf := *h
		if copyOf.Intact() || copyOf.Close() != ErrRecoveryRequired || !h.Intact() {
			t.Fatal("copied handle accepted or original disturbed")
		}
		if err := h.Close(); err != nil || h.Intact() || h.ClaimFleet() != ErrRecoveryRequired {
			t.Fatal("closed claim reusable", err)
		}
	} else if h != nil || !errors.Is(err, ErrRecoveryRequired) {
		t.Fatal("unsafe claim accepted", err)
	}
	after, statErr := os.Lstat(fleetIdentityPath)
	if statErr != nil {
		t.Fatal("lease path removed after return", statErr)
	}
	if original != nil && (!os.SameFile(original, after) || original.Mode() != after.Mode() || original.Size() != after.Size() || !original.ModTime().Equal(after.ModTime())) {
		t.Fatal("preexisting lease changed")
	}
	if which == "preexisting_symlink" {
		if _, err := os.Lstat("/run/reboot-fleet-missing"); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("followed preexisting symlink", err)
		}
	}
	if !preexisting {
		f, err := os.OpenFile(fleetIdentityPath, os.O_RDONLY|unix.O_NOFOLLOW, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatal("returned claim retained a leaked lock", err)
		}
	}
}
