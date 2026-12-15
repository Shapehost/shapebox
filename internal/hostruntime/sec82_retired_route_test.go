package hostruntime

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// At the retirement midpoint both names are witnesses. Each read must
// sync the file and its own directory before replay can return the route.
func TestSEC82RetiredRouteReadBarriers(t *testing.T) {
	f := &PersistentFleet{
		dir:    filepath.Join(t.TempDir(), "fleet"),
		limits: FleetLimits{UIDBase: 200000, GIDBase: 300000},
	}
	if err := os.Mkdir(f.dir, 0700); err != nil {
		t.Fatal(err)
	}
	owner, id := testID, strings.Repeat("3", 32)
	base := fleetEntry{
		Version: 1, OperationID: owner, Owner: owner, NetworkMode: "isolated_no_nic",
		RuntimeUID: f.limits.UIDBase, RuntimeGID: f.limits.GIDBase,
		CommandSHA256: strings.Repeat("a", 64), ProfileSHA256: profileHash(f.p),
	}
	want := base
	want.OperationID = id
	want.CommandSHA256 = strings.Repeat("b", 64)
	if err := writeExclusive(f.dir, id+".json", want); err != nil {
		t.Fatal(err)
	}
	entries := map[string]fleetEntry{owner: base, id: want}
	live := filepath.Join(f.dir, id+".json")
	raw, err := os.ReadFile(live)
	if err != nil {
		t.Fatal(err)
	}
	retired := fleetRetiredRoutePath(f.dir, owner, id)
	if err := os.MkdirAll(filepath.Dir(retired), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(retired, raw, 0600); err != nil {
		t.Fatal(err)
	}

	file := "fsync:read:" + id + ".json"
	barriers := []string{file, "dirfsync:dir:retired-routes", file, "dirfsync:dir:fleet"}
	check := func(fail int) {
		t.Helper()
		var seen []string
		defer func() { durableHook = nil }()
		durableHook = func(op durableOp) error {
			if !op.Done {
				seen = append(seen, op.Kind+":"+op.Label)
				if len(seen) == fail {
					return unix.EIO
				}
			}
			return nil
		}
		got, data, found, err := f.retiredRoute(entries, owner, id)
		if fail > 0 {
			var wantErr error = unix.EIO
			if fail > 2 {
				wantErr = ErrRecoveryRequired
			}
			if !errors.Is(err, wantErr) || found || data != nil || got != (fleetEntry{}) || !slices.Equal(seen, barriers[:fail]) {
				t.Fatalf("failure at barrier %d: route=%+v found=%v data=%d err=%v trace=%v", fail, got, found, len(data), err, seen)
			}
			return
		}
		if err != nil || !found || !sameFleetEntry(got, want) || !bytes.Equal(data, raw) || !slices.Equal(seen, barriers) {
			t.Fatalf("replay: route=%+v found=%v data=%d err=%v trace=%v", got, found, len(data), err, seen)
		}
	}
	check(0)
	for i := range barriers {
		check(i + 1)
		check(0)
	}
	// Once the live name has been removed only the retired pair remains.
	if err := os.Remove(live); err != nil {
		t.Fatal(err)
	}
	delete(entries, id)
	barriers = barriers[:2]
	check(0)
	if _, err := os.Stat(live); !os.IsNotExist(err) {
		t.Fatal("live route after replay", err)
	}
}
