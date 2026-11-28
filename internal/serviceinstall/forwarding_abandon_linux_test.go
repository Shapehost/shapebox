//go:build linux

package serviceinstall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestWorkspaceDrainExceptSkipsOnlyTheExactFleetEntries: the teardown-only
// exemption leaves out exactly the named owner directory and routing records;
// everything else is still the full verifier, and a malformed, missing or
// partial exemption refuses.
func TestWorkspaceDrainExceptSkipsOnlyTheExactFleetEntries(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	ws, e := os.MkdirTemp("/run", "agents-cloud-abandon-drain-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(ws)
	if e = os.Chmod(ws, 0700); e != nil {
		t.Fatal(e)
	}
	owner, resume, other := strings.Repeat("a", 32), strings.Repeat("b", 32), strings.Repeat("c", 32)
	mkdir := func(rel string) {
		t.Helper()
		if e := os.MkdirAll(filepath.Join(ws, rel), 0700); e != nil {
			t.Fatal(e)
		}
	}
	write := func(rel, body string) {
		t.Helper()
		if e := os.WriteFile(filepath.Join(ws, rel), []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
	}
	route := func(op string) string {
		return `{"owner":"` + owner + `","operation_id":"` + op + `","command_sha256":"` + strings.Repeat("d", 64) + `"}`
	}
	// An unsettled owner: checkpoint history the drain cannot resolve.
	mkdir("fleet/" + owner + "/persistent-checkpoints")
	write("fleet/"+owner+"/persistent-checkpoints/"+resume+".resume-intent.json", "{}")
	write("fleet/"+owner+".json", route(owner))
	write("fleet/"+resume+".json", route(resume))
	ctx := context.Background()
	if e = drainedWorkspace(ctx, ws); e == nil {
		t.Fatal("the full verifier accepted an unsettled owner")
	}
	exempt := func(paths ...string) error {
		skip, e := abandonedFleetPaths(paths)
		if e != nil {
			return e
		}
		return drainedWorkspaceExcept(ctx, ws, skip)
	}
	all := []string{"fleet/" + owner, "fleet/" + owner + ".json", "fleet/" + resume + ".json"}
	if e = exempt(all...); e != nil {
		t.Fatalf("exact exemption refused: %v", e)
	}
	for name, paths := range map[string][]string{
		"owner only":            {"fleet/" + owner},
		"routes only":           {"fleet/" + owner + ".json", "fleet/" + resume + ".json"},
		"one route missing":     {"fleet/" + owner, "fleet/" + owner + ".json"},
		"a path that is absent": append(append([]string{}, all...), "fleet/"+other),
	} {
		if e = exempt(paths...); e == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, paths := range map[string][]string{
		"empty":        {},
		"not fleet":    {"persistent-network"},
		"traversal":    {"fleet/../persistent-network"},
		"duplicate":    {"fleet/" + owner, "fleet/" + owner},
		"nested":       {"fleet/" + owner + "/persistent-checkpoints"},
		"uppercase id": {"fleet/" + strings.Repeat("A", 32)},
		"too many":     {"fleet/" + strings.Repeat("1", 32), "fleet/" + strings.Repeat("2", 32), "fleet/" + strings.Repeat("3", 32), "fleet/" + strings.Repeat("4", 32), "fleet/" + strings.Repeat("5", 32), "fleet/" + strings.Repeat("6", 32), "fleet/" + strings.Repeat("7", 32), "fleet/" + strings.Repeat("8", 32), "fleet/" + strings.Repeat("9", 32)},
	} {
		if _, e = abandonedFleetPaths(paths); !errors.Is(e, errAbandonedFleetPaths) {
			t.Errorf("%s: %v", name, e)
		}
	}
	// A second unsettled owner outside the exemption still refuses.
	mkdir("fleet/" + other + "/persistent-checkpoints")
	write("fleet/"+other+".json", `{"owner":"`+other+`","operation_id":"`+other+`","command_sha256":"`+strings.Repeat("d", 64)+`"}`)
	if e = exempt(all...); e == nil {
		t.Fatal("an unsettled owner outside the exemption was accepted")
	}
	os.RemoveAll(filepath.Join(ws, "fleet", other))
	os.Remove(filepath.Join(ws, "fleet", other+".json"))
	// A symlink at an exempted path is still refused (checked before the skip).
	os.Remove(filepath.Join(ws, "fleet", resume+".json"))
	if e = os.Symlink("/etc/hostname", filepath.Join(ws, "fleet", resume+".json")); e != nil {
		t.Fatal(e)
	}
	if e = exempt(all...); e == nil {
		t.Fatal("a symlinked exempted path was accepted")
	}
}

// TestWorkspaceDrainExceptHeldBindsOnlyTheWorkspacePool: the w3pp-e4
// variant validates its held claim ID, keeps every fleet rule of the
// exemption, and admits a held allocation only in the workspace's own pool:
// a persistent-network directory anywhere else is still the full verifier.
func TestWorkspaceDrainExceptHeldBindsOnlyTheWorkspacePool(t *testing.T) {
	for _, held := range []string{"", "x", strings.Repeat("A", 32), strings.Repeat("a", 31), "../" + strings.Repeat("a", 29)} {
		if e := VerifyForwardingWorkspaceDrainedExceptHeld(context.Background(), []string{"fleet/" + strings.Repeat("a", 32)}, held); !errors.Is(e, errAbandonedFleetPaths) {
			t.Errorf("held %q: %v", held, e)
		}
	}
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	ws, e := os.MkdirTemp("/run", "agents-cloud-abandon-held-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(ws)
	if e = os.Chmod(ws, 0700); e != nil {
		t.Fatal(e)
	}
	owner := strings.Repeat("a", 32)
	if e = os.MkdirAll(filepath.Join(ws, "fleet", owner, "persistent-checkpoints"), 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(ws, "fleet", owner+".json"), []byte(`{"owner":"`+owner+`","operation_id":"`+owner+`","command_sha256":"`+strings.Repeat("d", 64)+`"}`), 0600); e != nil {
		t.Fatal(e)
	}
	skip, e := abandonedFleetPaths([]string{"fleet/" + owner, "fleet/" + owner + ".json"})
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	// The held claim must exist: a workspace without a pool refuses (the
	// walk alone never reaches the pool verifier).
	if e = drainedWorkspaceExceptHeld(ctx, ws, skip, owner); e == nil {
		t.Fatal("a missing pool passed under the held exemption")
	}
	if e = drainedWorkspaceExcept(ctx, ws, skip); e != nil {
		t.Fatalf("the same workspace without the exemption: %v", e)
	}
	// A pool directory nested below another path is never the held one's.
	nested := filepath.Join(ws, "qualification", "persistent-network")
	if e = os.MkdirAll(nested, 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(nested, owner+".intent.json"), []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = drainedWorkspaceExceptHeld(ctx, ws, skip, owner); e == nil {
		t.Fatal("a nested pool record passed under the held exemption")
	}
}

// TestWorkspaceDrainExceptHeldRefusesTheClaimInAnotherPool: the held claim
// is admitted only in the workspace's own pool. Another pool holding a
// well-formed active allocation with the very same ID is checked by the full
// verifier and refuses, although the workspace's own pool holds the claim.
func TestWorkspaceDrainExceptHeldRefusesTheClaimInAnotherPool(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root-owned /run fixture required")
	}
	ws, e := os.MkdirTemp("/run", "agents-cloud-abandon-held-pool-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(ws)
	if e = os.Chmod(ws, 0700); e != nil {
		t.Fatal(e)
	}
	owner, held := strings.Repeat("a", 32), strings.Repeat("e", 32)
	if e = os.MkdirAll(filepath.Join(ws, "fleet", owner, "persistent-checkpoints"), 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(ws, "fleet", owner+".json"), []byte(`{"owner":"`+owner+`","operation_id":"`+owner+`","command_sha256":"`+strings.Repeat("d", 64)+`"}`), 0600); e != nil {
		t.Fatal(e)
	}
	// holdClaim writes the intent and active records of one live, active,
	// unstaged allocation of held into dir/persistent-network.
	holdClaim := func(dir string) {
		t.Helper()
		pool := filepath.Join(dir, "persistent-network")
		if e := os.MkdirAll(pool, 0700); e != nil {
			t.Fatal(e)
		}
		base := `"version":1,"id":"` + held + `","namespace":"ac-persistent-` + held + `","slot":1,"owner":"` + strings.Repeat("f", 64) + `","uplink":"eth0","created_at":"2026-11-27T00:00:00Z"`
		for name, body := range map[string]string{
			held + ".intent.json": `{` + base + `}`,
			held + ".active.json": `{` + base + `,"host_policy_sha256":"` + strings.Repeat("1", 64) + `","namespace_policy_sha256":"` + strings.Repeat("2", 64) + `","host_ifindex":7}`,
		} {
			if e := os.WriteFile(filepath.Join(pool, name), []byte(body), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	skip, e := abandonedFleetPaths([]string{"fleet/" + owner, "fleet/" + owner + ".json"})
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	holdClaim(ws)
	if e = drainedWorkspaceExceptHeld(ctx, ws, skip, held); e != nil {
		t.Fatalf("the workspace pool's own held claim refused: %v", e)
	}
	if e = drainedWorkspaceExcept(ctx, ws, skip); e == nil {
		t.Fatal("the held claim passed without the exemption")
	}
	other := filepath.Join(ws, "qualification")
	if e = os.MkdirAll(other, 0700); e != nil {
		t.Fatal(e)
	}
	if e = drainedWorkspaceExceptHeld(ctx, ws, skip, held); e != nil {
		t.Fatalf("an empty directory beside the pool refused: %v", e)
	}
	holdClaim(other)
	if e = drainedWorkspaceExceptHeld(ctx, ws, skip, held); e == nil {
		t.Fatal("another pool's claim with the held ID passed under the held exemption")
	}
	// The other pool alone holding it (the workspace's pool released or
	// absent) refuses too.
	if e = os.RemoveAll(filepath.Join(ws, "persistent-network")); e != nil {
		t.Fatal(e)
	}
	if e = drainedWorkspaceExceptHeld(ctx, ws, skip, held); e == nil {
		t.Fatal("only another pool's claim with the held ID passed under the held exemption")
	}
}
