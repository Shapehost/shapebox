//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// observeSuspendResidueDurable reads the durable half of suspendResidueFacts
// for suspend c in workspace p: the checkpoint journal, the store's
// publication trace, the jail outputs (jailfd is the open jail root, or -1
// when there is no jail) and the capture staging. It changes nothing: no
// lock file, no sweep, no repair. The caller holds the manager lock and adds
// the live owner facts. An unreadable or unexpected object becomes Foreign
// (unclassifiable), never "absent".
func observeSuspendResidueDurable(ctx context.Context, p Profile, c SuspendCommand, jailfd int) (suspendResidueFacts, error) {
	j, e := openCheckpointJournal(p.Workspace)
	if e != nil {
		// An unreadable journal is an unreadable projection.
		j = nil
	} else {
		defer j.Close()
	}
	return observeSuspendResidueDurableIn(ctx, j, p, c, jailfd)
}

// observeSuspendResidueDurableIn reads the projection from the journal j
// its caller holds (SEC-90 slice 3); a nil j is a journal that could not be
// opened.
func observeSuspendResidueDurableIn(ctx context.Context, j *checkpointJournal, p Profile, c SuspendCommand, jailfd int) (suspendResidueFacts, error) {
	f := suspendResidueFacts{CheckpointID: c.CheckpointID, RuntimeUID: p.UID, RuntimeGID: p.GID, HelperUID: uint32(os.Geteuid()), MemoryBytes: c.Resources.MemoryMiB << 20, DiskBytes: c.Resources.DiskMiB << 20}
	if !c.Valid() {
		return f, ErrInvalid
	}
	g, e := checkpointProjection{}, error(ErrRecoveryRequired)
	if j != nil {
		g, e = readCheckpointAccountingProjectionJ(ctx, j, p)
	}
	if e != nil {
		if ctx.Err() != nil {
			return f, ctx.Err()
		}
		f.Foreign = true
		return f, nil
	}
	id := c.Source.SuspendOperationID
	if _, settled := g.settledSuspends[id]; settled {
		// An abort settled it (CKP-105 S3): nothing is unsettled to classify.
		return f, ErrInvalid
	}
	intent, ok := g.suspends[id]
	f.Intent = ok
	if ok && intent.SHA256() != c.SHA256() {
		f.Foreign = true
	}
	_, f.Receipt = g.suspended[id]
	for sid := range g.suspends {
		if _, settled := g.suspended[sid]; !settled && sid != id {
			f.Foreign = true
		}
	}
	root := filepath.Join(p.Workspace, "checkpoint-artifacts")
	if _, e = os.Lstat(root); e == nil {
		store, e := checkpoint.OpenReader(root)
		if e != nil {
			f.Foreign = true
		} else {
			f.Store, e = store.PublicationTrace(ctx, c.CheckpointID)
			store.Close()
			if e != nil {
				if ctx.Err() != nil {
					return f, ctx.Err()
				}
				f.Foreign = true
			}
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		f.Foreign = true
	}
	if jailfd >= 0 {
		names, e := readDirNames(jailfd, 4096)
		if e != nil {
			f.Foreign = true
		}
		for _, name := range names {
			if !jailOutputName.MatchString(name) {
				continue
			}
			file, e := statResidue(jailfd, name)
			if e != nil {
				f.Foreign = true
				continue
			}
			f.Jail = append(f.Jail, file)
		}
	}
	capture := filepath.Join(p.Workspace, "checkpoint-captures", c.CheckpointID)
	st, e := os.Lstat(capture)
	switch {
	case errors.Is(e, os.ErrNotExist):
	case e != nil || !st.IsDir():
		f.Foreign = true
	default:
		f.CaptureDir = true
		fd, e := unix.Open(capture, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			f.Foreign = true
			break
		}
		names, e := readDirNames(fd, 16)
		if e != nil {
			f.Foreign = true
		}
		for _, name := range names {
			file, e := statResidue(fd, name)
			if e != nil {
				f.Foreign = true
				continue
			}
			f.Capture = append(f.Capture, file)
		}
		unix.Close(fd)
	}
	return f, nil
}

func statResidue(dir int, name string) (suspendResidueFile, error) {
	var st unix.Stat_t
	if e := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
		return suspendResidueFile{}, e
	}
	return suspendResidueFile{Name: name, Mode: st.Mode, UID: st.Uid, GID: st.Gid, Nlink: uint64(st.Nlink), Size: st.Size, Device: uint64(st.Dev), Inode: st.Ino}, nil
}

// readDirNames lists dir without following it; more than max entries is an
// error.
func readDirNames(dir int, max int) ([]string, error) {
	fd, e := unix.Openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "suspend-residue-directory")
	defer f.Close()
	names, e := f.Readdirnames(max + 1)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(names) > max {
		return nil, ErrRecoveryRequired
	}
	return names, nil
}
