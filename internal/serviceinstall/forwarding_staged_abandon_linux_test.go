//go:build linux

package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func stagedWant(id string) hostruntime.StagedPersistentNetwork {
	return hostruntime.StagedPersistentNetwork{ID: id}
}

// The W5‴ I.5 shape (M5 r4 abandon mode w5ppp-i5, runbook M-D): the
// workspace pool holds one allocation the transition launch staged and never
// activated (intent and staged records).
func writeStagedClaim(t *testing.T, dir, id string, records ...string) {
	t.Helper()
	pool := filepath.Join(dir, "persistent-network")
	if e := os.MkdirAll(pool, 0700); e != nil {
		t.Fatal(e)
	}
	base := `"version":1,"id":"` + id + `","namespace":"ac-persistent-` + id + `","slot":2,"owner":"` + strings.Repeat("f", 64) + `","uplink":"eth0","created_at":"2026-11-30T17:23:20Z"`
	staged := `{"tap_mac":"06:11:22:33:44:55",` + base + `,"host_policy_sha256":"` + strings.Repeat("1", 64) + `","namespace_policy_sha256":"` + strings.Repeat("2", 64) + `","host_ifindex":7,"inner_ifindex":3,"tap_ifindex":4,"namespace_device":4,"namespace_inode":4026532999}`
	bodies := map[string]string{".intent.json": `{` + base + `}`, ".staged.json": staged, ".activation-intent.json": staged, ".active.json": staged, ".released.json": staged}
	for _, r := range records {
		if e := os.WriteFile(filepath.Join(pool, id+r), []byte(bodies[r]), 0600); e != nil {
			t.Fatal(e)
		}
	}
}

// TestStagedAllocationRefusedByTheUnmodifiedDrainAndRecover: at the current
// code the drain verifier (the workspace half network-recover runs) and the
// w3pp-e4 held-claim variant both refuse a staged allocation, and the
// runtime half refuses its namespace. The staged variant admits exactly that
// one staged allocation of the workspace's own pool; a released record makes
// the unmodified verifier pass again.
func TestStagedAllocationRefusedByTheUnmodifiedDrainAndRecover(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	ws, e := os.MkdirTemp("/run", "agents-cloud-abandon-staged-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(ws)
	if e = os.Chmod(ws, 0700); e != nil {
		t.Fatal(e)
	}
	owner, route, staged := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("e", 32)
	if e = os.MkdirAll(filepath.Join(ws, "fleet", owner, "persistent-checkpoints"), 0700); e != nil {
		t.Fatal(e)
	}
	for _, op := range []string{owner, route, staged} {
		if e = os.WriteFile(filepath.Join(ws, "fleet", op+".json"), []byte(`{"owner":"`+owner+`","operation_id":"`+op+`","command_sha256":"`+strings.Repeat("d", 64)+`"}`), 0600); e != nil {
			t.Fatal(e)
		}
	}
	skip, e := abandonedFleetPaths([]string{"fleet/" + owner, "fleet/" + owner + ".json", "fleet/" + route + ".json", "fleet/" + staged + ".json"})
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	writeStagedClaim(t, ws, staged, ".intent.json", ".staged.json")
	if e = drainedWorkspaceExcept(ctx, ws, skip); e == nil {
		t.Fatal("the unmodified drain accepted a staged allocation")
	}
	if e = drainedWorkspaceExceptHeld(ctx, ws, skip, staged); e == nil {
		t.Fatal("the held (active-claim) exemption accepted a staged allocation")
	}
	if e = drainedWorkspaceExceptPool(ctx, ws, skip, stagedPool(staged)); e != nil {
		t.Fatalf("the staged exemption refused exactly the staged allocation: %v", e)
	}
	if e = drainedWorkspaceExceptPool(ctx, ws, skip, stagedPool(strings.Repeat("c", 32))); e == nil {
		t.Fatal("the staged exemption accepted an allocation of another ID")
	}
	t.Run("the staged ID in another pool", func(t *testing.T) {
		other := filepath.Join(ws, "qualification")
		writeStagedClaim(t, other, staged, ".intent.json", ".staged.json")
		defer os.RemoveAll(other)
		if e := drainedWorkspaceExceptPool(ctx, ws, skip, stagedPool(staged)); e == nil {
			t.Fatal("another pool's staged claim passed")
		}
	})
	t.Run("an activation intent is not staged", func(t *testing.T) {
		writeStagedClaim(t, ws, staged, ".activation-intent.json")
		defer os.Remove(filepath.Join(ws, "persistent-network", staged+".activation-intent.json"))
		if e := drainedWorkspaceExceptPool(ctx, ws, skip, stagedPool(staged)); e == nil {
			t.Fatal("an activation intent passed as staged")
		}
	})
	// After the release (the released record), the unmodified verifier.
	writeStagedClaim(t, ws, staged, ".released.json")
	if e = drainedWorkspaceExcept(ctx, ws, skip); e != nil {
		t.Fatalf("the unmodified drain refused a released allocation: %v", e)
	}
	if e = drainedWorkspaceExceptPool(ctx, ws, skip, stagedPool(staged)); e == nil {
		t.Fatal("the staged exemption accepted a released allocation (its claim must still be staged)")
	}
	// The exempted claim must be there: no pool at all refuses (at plan, not
	// after the helper stop).
	if e = os.RemoveAll(filepath.Join(ws, "persistent-network")); e != nil {
		t.Fatal(e)
	}
	if e = drainedWorkspaceExceptPool(ctx, ws, skip, stagedPool(staged)); e == nil {
		t.Fatal("the staged exemption passed with no pool")
	}
	if e = drainedWorkspaceExcept(ctx, ws, skip); e != nil {
		t.Fatalf("the unmodified drain refused a workspace without a pool: %v", e)
	}
}

// TestForwardingResidueRefusesTheStagedNamespace: network-recover's runtime
// half refuses while the staged allocation's namespace exists, so the
// release (and its namespace deletion) must precede 03.
func TestForwardingResidueRefusesTheStagedNamespace(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root /run/netns fixture required")
	}
	for _, root := range forwardingCgroupRoots {
		if _, e := os.Lstat(root); e == nil {
			t.Skip("a live runtime cgroup root exists on this host; the namespace half is tested alone elsewhere")
		}
	}
	if e := os.MkdirAll("/run/netns", 0755); e != nil {
		t.Fatal(e)
	}
	name := "/run/netns/ac-persistent-" + strings.Repeat("e", 32)
	if _, e := os.Lstat(name); e == nil {
		t.Skip("namespace name in use")
	}
	if e := os.WriteFile(name, nil, 0444); e != nil {
		t.Fatal(e)
	}
	defer os.Remove(name)
	ctx := context.Background()
	if e := forwardingRuntimeResidue(ctx); e == nil || !strings.Contains(e.Error(), "owned runtime namespace") {
		t.Fatalf("the staged namespace did not block forwarding recovery: %v", e)
	}
	os.Remove(name)
	if e := forwardingRuntimeResidue(ctx); e != nil {
		entries, _ := os.ReadDir("/run/netns")
		t.Fatalf("residue after removing the namespace: %v (%v)", e, entries)
	}
}

// TestStagedTeardownEntryPointsRefuseMalformedClaims: the exported staged
// functions accept only a 32-hex claim, and the release only the planned
// allocation's own.
func TestStagedTeardownEntryPointsRefuseMalformedClaims(t *testing.T) {
	ctx := context.Background()
	for _, id := range []string{"", "x", strings.Repeat("E", 32), strings.Repeat("e", 31)} {
		if VerifyForwardingWorkspaceDrainedExceptStaged(ctx, []string{"fleet/" + strings.Repeat("a", 32)}, id) == nil {
			t.Fatalf("drain accepted %q", id)
		}
		if _, e := VerifyIPv4ForwardingPreparedExceptStaged(ctx, "/nonexistent", id); e == nil {
			t.Fatalf("forwarding accepted %q", id)
		}
	}
	if e := ReleaseAbandonedStagedNetwork(ctx, strings.Repeat("e", 32), stagedWant(strings.Repeat("f", 32))); e == nil {
		t.Fatal("release accepted another allocation's planned value")
	}
}
