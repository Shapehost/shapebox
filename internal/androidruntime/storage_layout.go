package androidruntime

import (
	"errors"
	"path"
	"sort"
	"strings"
)

// Snapshot disks are the only guest block devices captured by a full-machine
// disk snapshot (hostruntime.SnapshotManifest Root and Data) and therefore the
// only places Android state may persist across snapshot, fork and restore.
const (
	SnapshotDiskRoot = "root"
	SnapshotDiskData = "data"
	RootDevice       = "/dev/vda"
	DataDevice       = "/dev/vdb"
)

// WritableMount declares one persistent writable mount of the Android template
// and the snapshot disk whose bytes back it. ContainerPath is set only for the
// Docker bind mount presented inside the Android container.
type WritableMount struct {
	Path          string `json:"path"`
	Disk          string `json:"disk"`
	Device        string `json:"device"`
	ContainerPath string `json:"container_path,omitempty"`
}

// ContainerBind is the only Docker mount of the Android container: persistent
// Android user data on the data disk, presented as the container's /data.
var ContainerBind = WritableMount{Path: "/data/android", Disk: SnapshotDiskData, Device: DataDevice, ContainerPath: "/data"}

// SnapshotDisks returns the disks captured by every full-machine snapshot.
func SnapshotDisks() []string { return []string{SnapshotDiskRoot, SnapshotDiskData} }

// WritableMounts is the complete persistent writable mount set of the Android
// template. Container layers live under /data/runtime/docker and containerd
// state under /data/runtime/containerd, both directories of the data disk
// (StoragePaths), not separate mounts. Volatile kernel/tmpfs mounts are not
// persistent storage and are separately constrained by guest readiness.
func WritableMounts() []WritableMount {
	return []WritableMount{
		{Path: "/", Disk: SnapshotDiskRoot, Device: RootDevice},
		{Path: "/data", Disk: SnapshotDiskData, Device: DataDevice},
		ContainerBind,
	}
}

// StoragePaths are the persistent directories that startup requires to be on
// the data disk device (and therefore inside the data snapshot).
func StoragePaths() []string {
	return []string{"/data", ContainerBind.Path, "/data/runtime", "/data/runtime/docker", "/data/runtime/containerd", "/data/import"}
}

var (
	ErrMountOutsideSnapshot = errors.New("Android writable mount outside the snapshot disk set")
	ErrMountSetMismatch     = errors.New("Android writable mount set differs from the snapshot-covered template set")
)

func diskDevice(disk string) (string, bool) {
	switch disk {
	case SnapshotDiskRoot:
		return RootDevice, true
	case SnapshotDiskData:
		return DataDevice, true
	}
	return "", false
}

// ValidateWritableMounts admits a declared Android writable mount set only when
// it is exactly the template set. Any mount backed by a disk outside the
// snapshot set, by a device that does not match its disk, or placed so that
// its bytes would land outside that disk is ErrMountOutsideSnapshot; a missing,
// duplicated or otherwise different set is ErrMountSetMismatch.
func ValidateWritableMounts(mounts []WritableMount) error {
	for _, m := range mounts {
		device, ok := diskDevice(m.Disk)
		if !ok || m.Device != device || !path.IsAbs(m.Path) || path.Clean(m.Path) != m.Path {
			return ErrMountOutsideSnapshot
		}
		if m.Disk == SnapshotDiskRoot && m.Path != "/" {
			// Root-disk paths are covered as part of "/", never as separate mounts.
			return ErrMountOutsideSnapshot
		}
		if m.Disk == SnapshotDiskData && m.Path != "/data" && !strings.HasPrefix(m.Path, "/data/") {
			return ErrMountOutsideSnapshot
		}
	}
	want := WritableMounts()
	if len(mounts) != len(want) {
		return ErrMountSetMismatch
	}
	got := append([]WritableMount(nil), mounts...)
	key := func(v []WritableMount) func(i, j int) bool {
		return func(i, j int) bool { return v[i].Path < v[j].Path }
	}
	sort.Slice(got, key(got))
	sort.Slice(want, key(want))
	for i := range want {
		if got[i] != want[i] {
			return ErrMountSetMismatch
		}
	}
	return nil
}
