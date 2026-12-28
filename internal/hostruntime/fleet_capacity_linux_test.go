//go:build linux

package hostruntime

import (
	"errors"
	"strings"
	"testing"
)

// Recover a stopped owner from disk, then admit a second owner. The stopped
// owner still consumes disk. Qualification consumes both memory and disk on
// the host, but none of the tenant fleet's quota.
func TestFleetAdmissionAfterStopRechecksHostAndAncestors(t *testing.T) {
	f := laneTestFleet(t)
	old, next := strings.Repeat("1", 32), strings.Repeat("2", 32)
	v := fleetTestRoute(t, f, old, old)
	fleetTestTerminal(t, f.managers[old], v, true)
	// Rebuild the manager from the saved route on every attempt. The
	// fixture has no installed runtime binaries to validate.
	manager := func(route fleetEntry) (*PersistentManager, error) {
		return &PersistentManager{ctx: f.ctx, p: f.ownerProfile(route)}, nil
	}
	entries, err := f.entries()
	if err != nil {
		t.Fatal(err)
	}
	f.limits.VCPUs, f.limits.MemoryMiB = 1, 768
	if err := f.ReserveAncestorMemory(256<<20, 128<<20); err != nil {
		t.Fatal(err)
	}
	limits := ancestorMemory{
		Persistent: 768 << 20, Smoke: 768 << 20,
		Helper: 1792 << 20, System: 1920 << 20,
	}
	var ancestorErr, hostErr error
	f.ancestorMemory = func() (ancestorMemory, error) { return limits, ancestorErr }
	hostReads := 0
	f.qualification.capacity = func(workspace string, active, retained int64) error {
		hostReads++
		if workspace != f.p.Workspace || active != 2 || retained != 3 {
			t.Fatalf("wrong host reservation: %q, %d active, %d retained", workspace, active, retained)
		}
		return hostErr
	}
	check := func(want error, reads int) {
		t.Helper()
		err := f.admissionWith(manager, entries, next, true)
		if !errors.Is(err, want) || hostReads != reads {
			t.Fatalf("got %v and %d host reads, want %v and %d", err, hostReads, want, reads)
		}
	}
	check(nil, 1)
	f.limits.DiskMiB--
	check(ErrBusy, 1)
	f.limits.DiskMiB++
	limits.System--
	check(ErrAncestorCapacity, 1)
	limits.System++
	ancestorErr = errors.New("unreadable memory.max")
	check(ancestorErr, 1)
	ancestorErr = nil
	hostErr = errors.New("statfs unavailable")
	check(hostErr, 2)
	hostErr = ErrBusy
	check(ErrBusy, 3)
	hostErr = nil
	check(nil, 4)
}

func TestHostMemoryAdmissionGuard(t *testing.T) {
	const enough = "MemAvailable:     1048576 kB\n"
	for _, c := range []struct {
		name, raw string
		reserved  int64
		want      bool
	}{
		{"exact", "MemTotal: 2097152 kB\n" + enough + "Cached: 512 kB\n", 768, true},
		{"above", "MemAvailable:\t1048577 kB\n", 768, true},
		{"below", "MemAvailable: 1048575 kB\n", 768, false},
		{"zero", "MemAvailable: 0 kB\n", 0, false},
		{"missing", "MemFree: 2097152 kB\n", 768, false},
		{"duplicate", enough + enough, 768, false},
		{"contradiction", "MemAvailable: 1 kB\n" + enough, 768, false},
		{"suffix", enough + "MemAvailable:9999999 kB\n", 768, false},
		{"garbage", "MemAvailable: 1048576 kB extra\n", 768, false},
		{"unit", "MemAvailable: 1048576 MB\n", 768, false},
		{"negative", "MemAvailable: -1 kB\n", 768, false},
		{"overflow", "MemAvailable: 9223372036854775807 kB\n", 768, false},
		{"invalid_reservation", enough, -1, false},
		{"oversized_reservation", enough, 1<<63 - 1, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if got := hostMemoryAvailable([]byte(c.raw), c.reserved); got != c.want {
				t.Fatalf("available = %t, want %t", got, c.want)
			}
		})
	}
}
