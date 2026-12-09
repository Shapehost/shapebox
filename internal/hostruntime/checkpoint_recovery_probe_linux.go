//go:build linux

package hostruntime

import (
	"context"
	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
	"os"
)

func checkpointProbeResources(manifest checkpoint.Manifest) persistentRecoveryProof {
	return func(ctx context.Context, p Profile, prepared PersistentOwnership, launched LaunchedOwnership) error {
		// Unlike poolLock, a probe must never create the shared lock file. Missing
		// prior network ownership infrastructure is retained as a recovery condition.
		lock, err := checkpointProbePoolLock("/run/agents-cloud-helper-network.lock")
		if err != nil {
			return err
		}
		defer lock.Close()
		backing, err := pinCheckpointRecoveryBacking(ctx, p, prepared, manifest)
		if err != nil {
			return err
		}
		defer backing()
		resources, err := inspectRecoveryResources(ctx, p, prepared, launched)
		if resources != nil {
			defer resources.close()
		}
		return err
	}
}

func checkpointProbePoolLock(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	lock := os.NewFile(uintptr(fd), "existing network ownership lock")
	fail := func(err error) (*os.File, error) { lock.Close(); return nil, err }
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 {
		return fail(ErrRecoveryRequired)
	}
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		return fail(ErrBusy)
	}
	return lock, nil
}
