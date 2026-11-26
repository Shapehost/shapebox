//go:build linux

package hostruntime

import (
	"errors"
	"testing"
)

// The fence runs inside the shared host-capacity check every fresh
// admission path uses, before the host MemAvailable/disk check, and it
// counts the qualification reserve as admitted memory.
func TestQualificationResourceCapacityChecksAncestors(t *testing.T) {
	f := laneTestFleet(t)
	host := 0
	f.qualification.capacity = func(string, int64, int64) error { host++; return nil }
	var limits ancestorMemory
	f.ancestorMemory = func() (ancestorMemory, error) { return limits, nil }
	if e := f.ReserveAncestorMemory(256<<20, 256<<20); e != nil {
		t.Fatal(e)
	}
	// 768 MiB tenant + 768 MiB qualification reserve + 256 MiB helper.
	limits = ancestorMemory{Persistent: unlimited, Smoke: unlimited, Helper: (768 + 768 + 256) << 20, System: unlimited}
	if e := f.qualificationResourceCapacity(768, 768); e != nil || host != 1 {
		t.Fatal("fitting admission refused", e, host)
	}
	limits.Helper--
	if e := f.qualificationResourceCapacity(768, 768); !errors.Is(e, ErrBusy) || !errors.Is(e, ErrAncestorCapacity) || host != 1 {
		t.Fatal("ancestor overflow reached the host check or was admitted", e, host)
	}
	// Review (PR #701): with the lane enabled, the qualification reserve
	// lives under smoke; a persistent parent sized to the tenant fleet alone
	// (as the envelope permits) must still admit up to that fleet.
	limits = ancestorMemory{Persistent: 1536 << 20, Smoke: 768 << 20, Helper: unlimited, System: unlimited}
	if e := f.qualificationResourceCapacity(1536, 768); e != nil {
		t.Fatal("tenant fleet charged with the qualification reserve", e)
	}
	if e := f.qualificationResourceCapacity(1537, 768); !errors.Is(e, ErrAncestorCapacity) {
		t.Fatal("persistent parent overflow admitted", e)
	}
	limits.Smoke--
	if e := f.qualificationResourceCapacity(768, 768); !errors.Is(e, ErrAncestorCapacity) {
		t.Fatal("smoke parent overflow admitted", e)
	}
	limits = ancestorMemory{Persistent: unlimited, Smoke: unlimited, Helper: unlimited, System: (1536+512)<<20 - 1}
	if e := f.qualificationResourceCapacity(768, 768); !errors.Is(e, ErrAncestorCapacity) {
		t.Fatal("system.slice overflow admitted", e)
	}
	// Without a lane nothing is charged to smoke.
	f.qualification = nil
	limits = ancestorMemory{Persistent: unlimited, Smoke: 0, Helper: unlimited, System: unlimited}
	if e := f.ancestorCapacity(768, 0); e != nil {
		t.Fatal("laneless admission charged to smoke", e)
	}
}
