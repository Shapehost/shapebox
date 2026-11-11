//go:build linux

package hostruntime

import (
	"context"
	"strings"
	"testing"
)

func TestCPUGenerationIgnoresFrequencyButBindsFeatures(t *testing.T) {
	a := "vendor_id : GenuineIntel\nmodel : 1\nflags : fpu vmx sse\ncpu MHz : 2500\n"
	b := "vendor_id : GenuineIntel\nmodel : 1\nflags : sse fpu vmx\ncpu MHz : 4200\n"
	x, e := cpuIdentity([]byte(a))
	if e != nil {
		t.Fatal(e)
	}
	y, e := cpuIdentity([]byte(b))
	if e != nil || x != y {
		t.Fatal("dynamic frequency changed identity", e)
	}
	z, e := cpuIdentity([]byte(strings.ReplaceAll(a, "vmx", "svm")))
	if e != nil || z == x {
		t.Fatal("CPU flags not bound", e)
	}
	z, e = cpuIdentity([]byte(a + "\n" + a))
	if e != nil || z == x {
		t.Fatal("CPU count not bound", e)
	}
	for _, bad := range []string{"", "flags : vmx", a + "model : 2\n"} {
		if _, e = cpuIdentity([]byte(bad)); e == nil {
			t.Fatal("accepted incomplete identity")
		}
	}
}
func TestObserveHostGenerationStable(t *testing.T) {
	p, _ := fixture(t)
	verify := func(context.Context, Profile) (uint64, uint64, error) { return 10, 20, nil }
	a, e := observeHostGenerationWithCgroups(context.Background(), p, verify)
	if e != nil {
		t.Fatal(e)
	}
	b, e := observeHostGenerationWithCgroups(context.Background(), p, verify)
	if e != nil || a.hash() != b.hash() || !a.valid() {
		t.Fatal("unstable live host generation", a, b, e)
	}
}
