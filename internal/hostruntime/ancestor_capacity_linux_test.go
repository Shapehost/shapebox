//go:build linux

package hostruntime

import (
	"errors"
	"os"
	"path/filepath"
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

// The observer reads exactly the persistent and smoke children, the helper
// cgroup and its parent; a missing, malformed or unprotected limit refuses
// instead of counting as unlimited. It needs root-owned 0755 parents, as on
// a real cgroupfs.
func TestObserveAncestorMemoryAt(t *testing.T) {
	base := t.TempDir()
	if trusted(base, true) != nil {
		t.Skip("needs a root-owned protected temporary directory")
	}
	helper := filepath.Join(base, "agents-cloud-helper.service")
	for _, dir := range []string{filepath.Join(helper, "persistent"), filepath.Join(helper, "smoke")} {
		if e := os.MkdirAll(dir, 0755); e != nil {
			t.Fatal(e)
		}
	}
	write := func(dir, value string) {
		if e := os.WriteFile(filepath.Join(dir, "memory.max"), []byte(value), 0644); e != nil {
			t.Fatal(e)
		}
	}
	write(base, "max\n")
	write(helper, "3221225472\n")
	write(filepath.Join(helper, "persistent"), "1073741824\n")
	write(filepath.Join(helper, "smoke"), "536870912\n")
	got, e := observeAncestorMemoryAt(helper)
	if e != nil || got != (ancestorMemory{Persistent: 1 << 30, Smoke: 512 << 20, Helper: 3 << 30, System: unlimited}) {
		t.Fatal("ancestor limits misread", got, e)
	}
	for _, dir := range []string{base, helper, filepath.Join(helper, "persistent"), filepath.Join(helper, "smoke")} {
		old, _ := os.ReadFile(filepath.Join(dir, "memory.max"))
		write(dir, "1073741824 \n")
		if _, e := observeAncestorMemoryAt(helper); e == nil {
			t.Fatal("malformed limit accepted at", dir)
		}
		os.Remove(filepath.Join(dir, "memory.max"))
		if _, e := observeAncestorMemoryAt(helper); e == nil {
			t.Fatal("missing limit accepted at", dir)
		}
		write(dir, string(old))
		if e := os.Chmod(dir, 0775); e != nil {
			t.Fatal(e)
		}
		if _, e := observeAncestorMemoryAt(helper); e == nil {
			t.Fatal("unprotected cgroup directory accepted at", dir)
		}
		if e := os.Chmod(dir, 0755); e != nil {
			t.Fatal(e)
		}
	}
	if _, e := observeAncestorMemoryAt(helper); e != nil {
		t.Fatal("restored limits refused", e)
	}
}
