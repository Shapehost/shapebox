//go:build linux

package hostruntime

import (
	"context"
	"strings"
	"testing"
)

// The root sanction command's observation and the helper's generation
// observation must yield the same stack on an unchanged host; otherwise a
// freshly sanctioned node would report "changed" at once.
func TestObserveHostStackEqualsGenerationStack(t *testing.T) {
	d := func(c string) string { return strings.Repeat(c, 64) }
	p := Profile{Workspace: t.TempDir(), Firecracker: Artifact{SHA256: firecrackerSHA}, Jailer: Artifact{SHA256: jailerSHA}, Kernel: Artifact{SHA256: d("3")}, RootFS: Artifact{SHA256: d("4")}, DataDisk: Artifact{SHA256: d("5")}}
	g, e := observeHostGenerationWithCgroups(context.Background(), p, func(context.Context, Profile) (uint64, uint64, error) { return 1, 2, nil })
	if e != nil {
		t.Skip("host generation unavailable in this environment:", e)
	}
	want, ok := HostStackOf(g)
	if !ok {
		t.Fatal("generation stack invalid", g)
	}
	got, e := observeHostStack(context.Background(), p)
	if e != nil || got != want || got.SHA256() != want.SHA256() {
		t.Fatal("sanction observation differs from the generation stack", got, want, e)
	}
	// The public entry point refuses unpinned binaries before observing.
	bad := p
	bad.Firecracker.SHA256 = jailerSHA
	if _, e = ObserveHostStack(context.Background(), bad); e == nil {
		t.Fatal("unpinned Firecracker accepted")
	}
}
