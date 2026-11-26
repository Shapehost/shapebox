package hostruntime

import (
	"errors"
	"math"
	"testing"
)

const unlimited = math.MaxUint64

func TestAncestorMemoryAdmitsBoundaries(t *testing.T) {
	r := ancestorReservation{HelperBytes: 256 << 20, NodeBytes: 128 << 20}
	exact := ancestorMemory{Persistent: 1024 << 20, Helper: (1024 + 256) << 20, System: (1024 + 256 + 128) << 20}
	if !exact.admits(1024, r) {
		t.Fatal("exactly fitting fleet refused")
	}
	if !(ancestorMemory{unlimited, unlimited, unlimited}).admits(1<<30, r) {
		t.Fatal("unlimited ancestors refused")
	}
	for name, a := range map[string]ancestorMemory{
		"persistent": {exact.Persistent - 1, exact.Helper, exact.System},
		"helper":     {exact.Persistent, exact.Helper - 1, exact.System},
		"system":     {exact.Persistent, exact.Helper, exact.System - 1},
	} {
		if a.admits(1024, r) {
			t.Fatal("one byte short accepted at", name)
		}
	}
	// The helper reservation counts at the helper and system levels only,
	// the node reservation at system.slice only.
	if !(ancestorMemory{1024 << 20, (1024 + 256) << 20, unlimited}).admits(1024, r) {
		t.Fatal("node reservation charged below system.slice")
	}
	if !(ancestorMemory{1024 << 20, unlimited, unlimited}).admits(1024, r) {
		t.Fatal("helper reservation charged to the persistent parent")
	}
	if !exact.admits(0, r) {
		t.Fatal("empty fleet refused")
	}
	// Legacy installations have no reservation but must still fit.
	if !(ancestorMemory{512 << 20, 512 << 20, 512 << 20}).admits(512, ancestorReservation{}) || (ancestorMemory{512 << 20, 512 << 20, 512 << 20}).admits(513, ancestorReservation{}) {
		t.Fatal("legacy fit boundary wrong")
	}
	for _, bad := range []int64{-1, math.MaxInt64, math.MaxInt64>>20 + 1} {
		if (ancestorMemory{unlimited, unlimited, unlimited}).admits(bad, r) {
			t.Fatal("invalid admitted memory accepted", bad)
		}
	}
	if (ancestorMemory{unlimited, unlimited, unlimited}).admits(1, ancestorReservation{HelperBytes: math.MaxUint64, NodeBytes: 1}) {
		t.Fatal("overflowing reservation accepted")
	}
	if (ancestorMemory{unlimited, unlimited, unlimited}).admits(1, ancestorReservation{HelperBytes: math.MaxUint64 - (1 << 20) + 1}) {
		t.Fatal("overflowing helper total accepted")
	}
}

func TestParseAncestorLimit(t *testing.T) {
	for raw, want := range map[string]uint64{"max\n": unlimited, "0\n": 0, "268435456\n": 268435456} {
		if got, ok := parseAncestorLimit(raw); !ok || got != want {
			t.Fatal("valid limit refused", raw, got, ok)
		}
	}
	for _, raw := range []string{"", "max", "max\n\n", " 1\n", "1 \n", "01\n", "-1\n", "+1\n", "9223372036854775808\n", "1\n2\n", "max max\n"} {
		if _, ok := parseAncestorLimit(raw); ok {
			t.Fatalf("invalid limit %q accepted", raw)
		}
	}
}

func TestAncestorCapacityFence(t *testing.T) {
	f := &PersistentFleet{}
	if e := f.ancestorCapacity(1 << 40); e != nil {
		t.Fatal("fence ran without the delegated cgroup root", e)
	}
	limits := ancestorMemory{Persistent: 2048 << 20, Helper: 2048 << 20, System: unlimited}
	reads := 0
	f.ancestorMemory = func() (ancestorMemory, error) { reads++; return limits, nil }
	if e := f.ReserveAncestorMemory(256<<20, 256<<20); e != nil {
		t.Fatal(e)
	}
	if e := f.ReserveAncestorMemory(1, 1); !errors.Is(e, ErrInvalid) {
		t.Fatal("reservation replaced", e)
	}
	if e := f.ancestorCapacity(2048 - 256); e != nil {
		t.Fatal("fitting fleet refused", e)
	}
	e := f.ancestorCapacity(2048 - 255)
	if !errors.Is(e, ErrBusy) || !errors.Is(e, ErrAncestorCapacity) {
		t.Fatal("over-ancestor fleet admitted", e)
	}
	if reads != 2 {
		t.Fatal("limits were not re-read for every admission", reads)
	}
	failure := errors.New("unreadable")
	f.ancestorMemory = func() (ancestorMemory, error) { return ancestorMemory{}, failure }
	if e := f.ancestorCapacity(0); !errors.Is(e, failure) {
		t.Fatal("read failure did not refuse", e)
	}
	for _, r := range [][2]uint64{{0, 1}, {1, 0}} {
		if e := (&PersistentFleet{}).ReserveAncestorMemory(r[0], r[1]); !errors.Is(e, ErrInvalid) {
			t.Fatal("zero reservation accepted", r)
		}
	}
}

func TestFleetAncestorObserverOnlyForDelegatedRoot(t *testing.T) {
	if fleetAncestorObserver(Profile{}) != nil || fleetAncestorObserver(Profile{CgroupRoot: "/sys/fs/cgroup/foreign"}) != nil {
		t.Fatal("fence enabled without the delegated cgroup root")
	}
	if fleetAncestorObserver(Profile{CgroupRoot: DelegatedCgroupRoot}) == nil {
		t.Fatal("fence disabled for the delegated cgroup root")
	}
}
