//go:build linux

package m3purge

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/m3teardown"
)

// TestEndToEndOnARealTeardownArchive purges archives written by
// internal/m3teardown's own Plan and Apply (its fixture), exported by
// TestExportAppliedArchiveForPurge into $M3PURGE_EXPORT/<installation>. It
// runs only when M3PURGE_EXPORT is set; the runbook's test procedure runs
// both in one container:
//
//	M3PURGE_EXPORT=$d go test -run TestExportAppliedArchiveForPurge ./internal/m3teardown
//	M3PURGE_EXPORT=$d go test -run TestEndToEnd ./internal/m3purge
func TestEndToEndOnARealTeardownArchive(t *testing.T) {
	dir := os.Getenv("M3PURGE_EXPORT")
	if dir == "" {
		t.Skip("M3PURGE_EXPORT not set")
	}
	load := func(name string) (*Env, Binding) {
		root := filepath.Join(dir, name)
		raw, err := os.ReadFile(filepath.Join(dir, name+".manifest-sha256"))
		if err != nil {
			t.Fatal(err)
		}
		e := testEnv(root)
		if name == Retained {
			// Put the 18 November teardown state where the purge reads its input.
			old := e.path(m3teardown.Install20261118.Stage)
			if err := os.Rename(old, e.path(filepath.Dir(TeardownState))); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(e.path(Stage), 0o700); err != nil {
			t.Fatal(err)
		}
		b := Binding{ManifestSHA256: strings.TrimSpace(string(raw)), Anchors: AnchorsOf(name), InventoryPrefixes: map[string]string{}}
		var rc m3teardown.Receipt
		if body, err := os.ReadFile(e.path(TeardownState + "/" + teardownReceipt)); err == nil {
			decodeStrict(body, &rc)
		}
		for _, a := range rc.Archived {
			if a.Present {
				b.InventoryPrefixes[a.Target] = a.InventorySHA256[:8]
			}
		}
		if rc.Scope != teardownScope {
			t.Fatalf("teardown scope %q differs from the purge's copy", rc.Scope)
		}
		return e, b
	}

	// The 18 November archive is refused even with Bound set to its values.
	e18, b18 := load(Retained)
	setBound(t, b18)
	if _, _, err := e18.Plan(context.Background(), PlanOptions{ManifestSHA256: b18.ManifestSHA256, Anchors: b18.Anchors}); err == nil {
		t.Fatal("plan accepted the 18 November teardown")
	}

	e, b := load(Installation)
	setBound(t, b)
	before := map[string]Inventory{}
	for _, a := range b.Anchors {
		inv, err := e.inventory(a)
		if err != nil {
			t.Fatal(err)
		}
		before[a] = inv
	}
	sha, p, err := e.Plan(context.Background(), PlanOptions{ManifestSHA256: b.ManifestSHA256, Anchors: b.Anchors})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range p.Removals {
		got = append(got, r.Path)
	}
	// The teardown fixture's tree (internal/m3teardown/fixture_linux_test.go):
	// its node state holds identity.json only.
	want := []string{
		"/etc/.agents-cloud-recovery-m3-20261119/services-configuration/ticket",
		"/etc/.agents-cloud-recovery-m3-20261119/input-configuration/ticket",
		"/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/private/bootstrap.token",
		"/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/private/database-url",
		"/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/private/execution.key",
		"/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/private/node-ca/ca-key.pem",
		"/etc/.agents-cloud-recovery-m3-20261119/control-plane-configuration/private/server-key.pem",
		"/var/lib/.agents-cloud-recovery-m3-20261119/server-ca/ca-key.pem",
		"/var/lib/agents-cloud/.recovery-m3-20261119/service-agent/identity.json",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("removals\n got %v\nwant %v", got, want)
	}
	rc, err := e.Apply(context.Background(), sha)
	if err != nil {
		t.Fatal(err)
	}
	gone := map[string]bool{}
	for _, r := range rc.Removed {
		gone[r.Path] = true
	}
	for a, inv := range before {
		after, err := e.inventory(a)
		if err != nil {
			t.Fatal(err)
		}
		for k, r := range inv {
			p := a + "/" + k
			if gone[p] {
				if _, ok := after[k]; ok {
					t.Fatalf("still present: %s", p)
				}
				continue
			}
			if after[k] != r {
				t.Fatalf("kept path changed: %s", p)
			}
		}
		if len(after) != len(inv)-countUnder(gone, a) {
			t.Fatalf("anchor %s path count", a)
		}
	}
}

func countUnder(paths map[string]bool, root string) int {
	n := 0
	for p := range paths {
		if under(p, root) {
			n++
		}
	}
	return n
}
