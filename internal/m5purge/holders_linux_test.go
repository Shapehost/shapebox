//go:build linux

package m5purge

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// TestOpenHoldersMatchDeviceAndMapping pins two parts of openHolders the
// fixture tests cannot reach, since every fixture file is on one filesystem:
// a holder must match the device as well as the inode number (an inode
// number is unique only within one filesystem), for a descriptor and for a
// mapping; and a mapping whose descriptor is closed still holds the file.
func TestOpenHoldersMatchDeviceAndMapping(t *testing.T) {
	p := t.TempDir() + "/held"
	if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(p, &st); err != nil {
		t.Fatal(err)
	}
	dev, ino := uint64(st.Dev), st.Ino
	// A device number no filesystem here has: the same inode number on it is
	// another file.
	other := unix.Mkdev(4095, 0xfffff)
	if other == dev {
		t.Fatal("the test file is on the unused device")
	}
	self := os.Getpid()
	held := func(what string, dev uint64, want bool) {
		t.Helper()
		pids, err := openHolders(dev, ino)
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		if slices.Contains(pids, self) != want {
			t.Fatalf("%s: holders %v, want this process (%d) %v", what, pids, self, want)
		}
	}

	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	held("descriptor", dev, true)
	held("descriptor, same inode number on another device", other, false)

	data, err := unix.Mmap(int(f.Fd()), 0, 1, unix.PROT_READ, unix.MAP_SHARED)
	if err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	held("mapping without a descriptor", dev, true)
	held("mapping, same inode number on another device", other, false)
	if ok, err := mapsHold("/proc/self/maps", other, ino); err != nil || ok {
		t.Fatalf("mapsHold matched the inode number on another device: %v %v", ok, err)
	}
	if err = unix.Munmap(data); err != nil {
		t.Fatal(err)
	}
	held("closed and unmapped", dev, false)
}

func TestHolderScanFailureStopsBeforeUnlink(t *testing.T) {
	f := newFixture(t, true)
	sha, plan := f.mustPlan()
	before := f.snapshot()
	point := fmt.Sprintf("after-intent:%d", plan.Removals[0].Index)
	f.env.Fault = func(at string) error {
		if at == point {
			f.env.Holders = func(uint64, uint64) ([]int, error) { return nil, unix.EIO }
		}
		return nil
	}
	if _, err := f.apply(sha); !errors.Is(err, unix.EIO) {
		t.Fatalf("expected scan failure after first intent, got %v", err)
	}
	f.assertOnlyRemoved(before, f.snapshot(), nil)
}
