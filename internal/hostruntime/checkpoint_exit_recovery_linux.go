//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
)

func pinCheckpointRecoveryBacking(ctx context.Context, p Profile, prepared PersistentOwnership, m checkpoint.Manifest) (func(), error) {
	return pinCheckpointRecoveryBackingLocation(ctx, p, prepared, m, false)
}
func pinCheckpointRecoveryBackingLocation(ctx context.Context, p Profile, prepared PersistentOwnership, m checkpoint.Manifest, ambiguousQuarantine bool) (func(), error) {
	work, err := transitionRecoveryWorkRoot(p, prepared, ambiguousQuarantine)
	if err != nil {
		return nil, err
	}
	jail, _, err := recoveryOpen(filepath.Join(work, "jails", "firecracker", prepared.OperationID, "root"), prepared.Jail, true, false)
	if err != nil {
		return nil, err
	}
	files := []*os.File{jail}
	closeAll := func() {
		for _, f := range files {
			f.Close()
		}
	}
	for _, item := range []struct {
		name     string
		artifact checkpoint.Artifact
	}{{"checkpoint-memory.bin", m.Artifacts.Memory}, {"checkpoint-state.bin", m.Artifacts.State}} {
		fd, e := unix.Openat(int(jail.Fd()), item.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if e != nil {
			closeAll()
			return nil, e
		}
		f := os.NewFile(uintptr(fd), item.name)
		files = append(files, f)
		var st unix.Stat_t
		if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0444 || st.Uid != 0 || st.Gid != uint32(os.Getegid()) || st.Nlink != 1 || st.Size != item.artifact.Bytes {
			closeAll()
			return nil, ErrRecoveryRequired
		}
		h, e := hashRetained(ctx, f, retainedDiskSeal{Bytes: item.artifact.Bytes})
		if e != nil || h.SHA256 != item.artifact.SHA256 {
			closeAll()
			return nil, ErrRecoveryRequired
		}
	}
	return closeAll, nil
}
