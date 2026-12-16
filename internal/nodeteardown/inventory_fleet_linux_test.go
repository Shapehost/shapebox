package nodeteardown

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInventoryFleetObservationBoundary(t *testing.T) {
	root := t.TempDir()
	workspace, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer workspace.Close()
	fleet := filepath.Join(root, "fleet")
	mkdir := func(path string) {
		t.Helper()
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
	}
	mkdir(fleet)
	const first = "00000000000000000000000000000001"
	const second = "00000000000000000000000000000002"
	mkdir(filepath.Join(fleet, first))
	before, names, err := inventoryFleetSnapshot(workspace)
	if err != nil || len(names) != 1 || !inventoryFleetUnchanged(workspace, before, names) {
		t.Fatal("stable fleet refused", err)
	}
	mkdir(filepath.Join(fleet, second))
	if inventoryFleetUnchanged(workspace, before, names) {
		t.Fatal("late owner accepted")
	}
	// Isolate the enumeration check even when both stat observations coincide.
	current, names2, err := inventoryFleetSnapshot(workspace)
	if err != nil || inventoryFleetUnchanged(workspace, current, names) {
		t.Fatal("incomplete listing accepted", err)
	}
	if err := os.Rename(fleet, fleet+".previous"); err != nil {
		t.Fatal(err)
	}
	mkdir(fleet)
	mkdir(filepath.Join(fleet, first))
	mkdir(filepath.Join(fleet, second))
	if inventoryFleetUnchanged(workspace, current, names2) {
		t.Fatal("replacement with identical owner names accepted")
	}
}
