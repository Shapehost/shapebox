//go:build integration

package serviceinstall

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

// Use a unified hierarchy with system.slice and neither Shapebox service
// group present. Do not start or stop services to satisfy this test.
func TestRollbackHostGroups(t *testing.T) {
	if os.Getenv("SHAPEBOX_TEST_ROLLBACK_HOST_READS") != "1" {
		t.Skip("requires explicit read-only host cgroup review")
	}
	root, err := os.Open("/sys/fs/cgroup")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if !stoppedUpgradeRoot(root) {
		t.Fatal("expected the original unified cgroup mount")
	}
	var base, slice unix.Stat_t
	if err := unix.Fstat(int(root.Fd()), &base); err != nil {
		t.Fatal(err)
	}
	if err := unix.Fstatat(int(root.Fd()), "system.slice", &slice, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		t.Fatal(err)
	}
	if base.Dev != slice.Dev || base.Ino == 0 || slice.Ino == 0 || base.Ino == slice.Ino || slice.Mode&unix.S_IFMT != unix.S_IFDIR {
		t.Fatal("invalid system.slice identity")
	}
	device := uint64(base.Dev)
	want := [4]uint64{base.Ino, slice.Ino, 0, 0}
	for pass := range 2 {
		got, err := rollbackGroups(root, device, "", "")
		if err != nil || got != want || !stoppedUpgradeRoot(root) {
			t.Fatalf("pass %d: expected stable hierarchy with both service groups absent, got %v, %v", pass+1, got, err)
		}
		if pass == 0 {
			for _, tc := range []struct {
				device       uint64
				node, helper string
			}{
				{device + 1, "", ""},
				{device, nodeMemoryCgroup, ""},
				{device, "", helperMemoryCgroup},
			} {
				got, err := rollbackGroups(root, tc.device, tc.node, tc.helper)
				if err != ErrRecoveryRequired || got != [4]uint64{} {
					t.Fatalf("unexpected result for %+v: %v, %v", tc, got, err)
				}
			}
		}
	}
}
