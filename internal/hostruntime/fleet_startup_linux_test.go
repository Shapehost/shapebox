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
)

// Use only in a disposable root CI container with its own /run. The real
// identity lease lives until container teardown. Never unlink a live lock.
// All preparation callbacks are local stubs and never touch cgroups.
func TestDelegatedFleetStartup(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_FLEET_STARTUP") != "1" {
		t.Skip("requires a disposable Linux CI container")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil || os.Geteuid() != 0 {
		t.Fatal("expected a disposable root Docker container")
	}
	p := Profile{CgroupRoot: DelegatedCgroupRoot}
	limits := FleetLimits{UIDBase: 200000, GIDBase: 200000, VCPUs: 1, MemoryMiB: 1024, DiskMiB: 1024}
	unexpected := func(context.Context, Profile, ...FleetLimits) error {
		t.Fatal("unexpected delegated preparation")
		return ErrInvalid
	}
	const child = "SHAPEBOX_TEST_FLEET_CONTENDER"
	const confirmed = "contender refused before preparation"
	if os.Getenv(child) == "1" {
		if lease, err := fleetIdentityLock(limits); !errors.Is(err, ErrBusy) || lease != nil {
			t.Fatalf("identity lease available during preparation: %v", err)
		}
		if fleet, err := newPersistentFleet(t.Context(), p, limits, unexpected); !errors.Is(err, ErrBusy) || fleet != nil {
			t.Fatalf("competing fleet startup: %v", err)
		}
		t.Log(confirmed)
		return
	}
	if _, err := os.Lstat(fleetIdentityPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected an isolated /run with no existing fleet lease")
	}
	checkReleased := func(t *testing.T) {
		t.Helper()
		lease, err := fleetIdentityLock(limits)
		if err != nil {
			t.Fatal("identity lease not released", err)
		}
		if !fleetIdentityIntact(lease, limits) {
			lease.Close()
			t.Fatal("fresh identity lease failed verification")
		}
		if err := lease.Close(); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("prepare_refused", func(t *testing.T) {
		refusal := errors.New("preparation refused")
		calls := 0
		prepare := func(ctx context.Context, got Profile, budget ...FleetLimits) error {
			calls++
			if got.CgroupRoot != p.CgroupRoot || len(budget) != 1 || budget[0] != limits {
				t.Fatal("wrong delegated preparation inputs")
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, exe, "-test.v", "-test.run=^TestDelegatedFleetStartup$")
			cmd.Env = []string{"SHAPEBOX_TEST_FLEET_STARTUP=1", child + "=1"}
			out, err := cmd.CombinedOutput()
			if err != nil || !bytes.Contains(out, []byte(confirmed)) {
				t.Fatalf("independent fleet contender: %v\n%s", err, out)
			}
			return refusal
		}
		fleet, err := newPersistentFleet(t.Context(), p, limits, prepare)
		if fleet != nil || !errors.Is(err, refusal) || calls != 1 {
			t.Fatalf("prepare called %d times, startup returned %v", calls, err)
		}
		checkReleased(t)
	})
	t.Run("alias_during_preparation", func(t *testing.T) {
		alias := fleetIdentityPath + ".test-alias"
		prepare := func(context.Context, Profile, ...FleetLimits) error {
			if err := os.Link(fleetIdentityPath, alias); err != nil {
				t.Fatal(err)
			}
			return nil
		}
		fleet, err := newPersistentFleet(t.Context(), p, limits, prepare)
		if fleet != nil || !errors.Is(err, ErrRecoveryRequired) {
			t.Fatal("accepted aliased identity lock", err)
		}
		if err := os.Remove(alias); err != nil {
			t.Fatal(err)
		}
		checkReleased(t)
	})
	t.Run("cancel_before", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if fleet, err := newPersistentFleet(ctx, p, limits, unexpected); fleet != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("already canceled startup: %v", err)
		}
		checkReleased(t)
	})
	t.Run("cancel_during", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		calls := 0
		prepare := func(context.Context, Profile, ...FleetLimits) error {
			calls++
			cancel()
			return nil
		}
		fleet, err := newPersistentFleet(ctx, p, limits, prepare)
		if fleet != nil || !errors.Is(err, context.Canceled) || calls != 1 {
			t.Fatalf("prepare called %d times, canceled startup returned %v", calls, err)
		}
		checkReleased(t)
	})
}
