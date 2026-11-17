package androidruntime

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestWritableMountsAreExactlyTheSnapshotSet(t *testing.T) {
	mounts := WritableMounts()
	if ValidateWritableMounts(mounts) != nil {
		t.Fatal("template mount set refused")
	}
	disks := map[string]bool{}
	for _, m := range mounts {
		disks[m.Disk] = true
	}
	want := map[string]bool{}
	for _, d := range SnapshotDisks() {
		want[d] = true
	}
	if !reflect.DeepEqual(disks, want) || !reflect.DeepEqual(SnapshotDisks(), []string{"root", "data"}) {
		t.Fatal("writable mounts do not span exactly the snapshot disks", disks)
	}
	if ContainerBind.Path != "/data/android" || ContainerBind.Disk != SnapshotDiskData || ContainerBind.ContainerPath != "/data" {
		t.Fatal("Android user data is not on the data disk", ContainerBind)
	}
	for _, p := range StoragePaths() {
		if p != "/data" && !strings.HasPrefix(p, "/data/") {
			t.Fatal("startup storage path outside the data snapshot", p)
		}
	}
	// The created container must use exactly the declared bind.
	f := &fakeRunner{}
	if e := Start(t.Context(), f); e != nil {
		t.Fatal(e)
	}
	created := false
	for _, c := range f.calls {
		if strings.HasPrefix(c, "/usr/bin/docker create ") {
			created = true
			if !strings.Contains(c, " --mount type=bind,src=/data/android,dst=/data ") || strings.Count(c, "--mount") != 1 || strings.Contains(c, " -v ") || strings.Contains(c, "--tmpfs") || strings.Contains(c, "--volume") {
				t.Fatal("container storage differs from the snapshot-covered bind", c)
			}
			if strings.Count(c, "--publish") != 1 || !strings.Contains(c, " --publish 127.0.0.1:5555:5555/tcp ") {
				t.Fatal("container publication differs from loopback ADB", c)
			}
		}
	}
	if !created {
		t.Fatal("no container create observed")
	}
}

func TestWritableMountsRefuseOutsideSnapshot(t *testing.T) {
	plus := func(m WritableMount) []WritableMount { return append(WritableMounts(), m) }
	for name, tc := range map[string]struct {
		mounts []WritableMount
		want   error
	}{
		"third-disk":     {plus(WritableMount{Path: "/data/x", Disk: "scratch", Device: "/dev/vdc"}), ErrMountOutsideSnapshot},
		"wrong-device":   {plus(WritableMount{Path: "/data/x", Disk: "data", Device: "/dev/vdc"}), ErrMountOutsideSnapshot},
		"root-submount":  {plus(WritableMount{Path: "/var/lib/x", Disk: "root", Device: "/dev/vda"}), ErrMountOutsideSnapshot},
		"data-elsewhere": {plus(WritableMount{Path: "/srv", Disk: "data", Device: "/dev/vdb"}), ErrMountOutsideSnapshot},
		"prefix-trick":   {plus(WritableMount{Path: "/database", Disk: "data", Device: "/dev/vdb"}), ErrMountOutsideSnapshot},
		"relative":       {plus(WritableMount{Path: "data/x", Disk: "data", Device: "/dev/vdb"}), ErrMountOutsideSnapshot},
		"unclean":        {plus(WritableMount{Path: "/data/../etc", Disk: "data", Device: "/dev/vdb"}), ErrMountOutsideSnapshot},
		"tmpfs":          {plus(WritableMount{Path: "/data/tmp", Disk: "tmpfs", Device: "tmpfs"}), ErrMountOutsideSnapshot},
		"extra-data":     {plus(WritableMount{Path: "/data/media", Disk: "data", Device: "/dev/vdb", ContainerPath: "/sdcard"}), ErrMountSetMismatch},
		"missing":        {WritableMounts()[:2], ErrMountSetMismatch},
		"duplicate":      {append(WritableMounts()[:2], WritableMounts()[1]), ErrMountSetMismatch},
		"none":           {nil, ErrMountSetMismatch},
	} {
		if e := ValidateWritableMounts(tc.mounts); !errors.Is(e, tc.want) {
			t.Fatal(name, e)
		}
	}
}
