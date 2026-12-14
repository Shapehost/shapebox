//go:build linux

package hostruntime

import (
	"context"
	"reflect"
	"runtime"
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
	if runtime.GOARCH != "amd64" {
		g, err := observeHostGenerationWithCgroups(context.Background(), p, func(context.Context, Profile) (uint64, uint64, error) {
			t.Fatal("cgroup observation on unsupported host")
			return 0, 0, nil
		})
		if err == nil || err.Error() != "only qualified amd64 generation supported" || !reflect.DeepEqual(g, HostGeneration{}) {
			t.Fatal("expected unsupported host refusal", err)
		}
		t.Log("unsupported architecture refused, checking synthetic generation stability")
	}
	verify := func(context.Context, Profile) (uint64, uint64, error) { return 10, 20, nil }
	a, e := generationForBindingTest(t, p, verify)
	if e != nil {
		t.Fatal(e)
	}
	b, e := generationForBindingTest(t, p, verify)
	if e != nil || a.hash() != b.hash() || !a.valid() {
		t.Fatal("unstable host generation", a, b, e)
	}
}

// Keep the full live path on amd64. Other architectures can test the
// binding logic with synthetic host facts, never as host qualification.
func generationForBindingTest(t *testing.T, p Profile, verify func(context.Context, Profile) (uint64, uint64, error)) (HostGeneration, error) {
	t.Helper()
	ctx := context.Background()
	if runtime.GOARCH == "amd64" {
		return observeHostGenerationWithCgroups(ctx, p, verify)
	}
	t.Log("synthetic host facts for profile and cgroup binding on", runtime.GOARCH)
	g, err := fixedGeneration(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	captureGenerationProfile(&g, p)
	return bindGenerationRuntime(ctx, p, g, verify)
}
