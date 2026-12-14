//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"

	"golang.org/x/sys/unix"
)

// Read just the journals needed for the deletion proof. In particular, never
// open a payload or special file, even if it occupies a record's name. Keep
// metadata (including negative lookups) for a final check below the same pin.
type deletedSnapshotReader struct {
	requireLocalForks bool
	ctx               context.Context
	root              *os.File
	stats             map[string]unix.Stat_t
	records           map[string][]byte
	inventory         recoveryInventorySnapshot
}

func (r *deletedSnapshotReader) pin(name string) (int, unix.Stat_t, error) {
	var st unix.Stat_t
	fd, err := unix.Openat2(int(r.root.Fd()), name, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: journalResolve | unix.RESOLVE_NO_XDEV,
	})
	if err != nil {
		return -1, st, err
	}
	if err = unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return -1, st, err
	}
	return fd, st, nil
}

func (r *deletedSnapshotReader) unchanged() error {
	for name, before := range r.stats {
		if err := r.ctx.Err(); err != nil {
			return err
		}
		fd, now, err := r.pin(name)
		if err == nil {
			unix.Close(fd)
		}
		if errors.Is(err, unix.ENOENT) && before.Ino == 0 {
			continue
		}
		if err != nil || !inventorySameStat(before, now) {
			return fmt.Errorf("%w: changed snapshot evidence at %s", ErrRecoveryRequired, name)
		}
	}
	return nil
}

// open checks each directory leading to a journal, including the owner
// directories. Only ENOENT is absence. A symlink, mount or permission error
// cannot make an optional record disappear.
func (r *deletedSnapshotReader) open(name string, directory bool) (*os.File, error) {
	return r.openBounded(name, directory, recoveryNodeHeldRecordMaxBytes)
}

func (r *deletedSnapshotReader) openBounded(name string, directory bool, limit int64) (*os.File, error) {
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	if parent := path.Dir(name); parent != "." {
		if _, seen := r.stats[parent]; !seen {
			dir, err := r.open(parent, true)
			if err != nil {
				return nil, err
			}
			dir.Close()
		}
	}
	pin, st, err := r.pin(name)
	if errors.Is(err, unix.ENOENT) {
		r.stats[name] = unix.Stat_t{}
		return nil, unix.ENOENT
	}
	if err != nil {
		return nil, err
	}
	defer unix.Close(pin)
	if old, ok := r.stats[name]; ok && !inventorySameStat(old, st) {
		return nil, ErrRecoveryRequired
	}
	r.stats[name] = st
	if st.Uid != 0 || st.Ino == 0 {
		return nil, ErrRecoveryRequired
	}
	var fd int
	if directory {
		if st.Mode != unix.S_IFDIR|0700 {
			return nil, ErrRecoveryRequired
		}
		fd, err = unix.Openat(pin, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	} else {
		if st.Mode != unix.S_IFREG|0600 || st.Nlink != 1 || st.Size < 1 || st.Size > limit {
			return nil, ErrRecoveryRequired
		}
		// As in openInventoryRegularOrDirectory, reopen only the O_PATH pin.
		fd, err = unix.Open(fmt.Sprintf("/proc/self/fd/%d", pin), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	}
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func (r *deletedSnapshotReader) record(name string) ([]byte, error) {
	return r.recordBounded(name, recoveryNodeHeldRecordMaxBytes)
}

func (r *deletedSnapshotReader) recordBounded(name string, limit int64) ([]byte, error) {
	// One stopped source may have many captures. Count and read each
	// distinct record only once. unchanged rechecks every pin at the end.
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	if b, ok := r.records[name]; ok {
		if int64(len(b)) > limit {
			return nil, ErrRecoveryRequired
		}
		return b, nil
	}
	f, err := r.openBounded(name, false, limit)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st := r.stats[name]
	if st.Size > MaxRebootContractBytes-r.inventory.metadataBytes {
		return nil, ErrRecoveryRequired
	}
	raw, err := io.ReadAll(io.LimitReader(f, st.Size+1))
	after, statErr := journalStat(f)
	if err != nil || statErr != nil || !inventorySameStat(st, after) || int64(len(raw)) != st.Size {
		return nil, ErrRecoveryRequired
	}
	if r.records == nil {
		r.records = map[string][]byte{}
	}
	r.records[name] = raw
	r.inventory.metadataBytes += st.Size
	return raw, nil
}

// load admits only the four record names and one seal per pair, and the
// bounded export and restore reference journals. The inventory validators
// below still have to prove closure and every cross-record binding.
func (r *deletedSnapshotReader) load(dir string, limit int) error {
	f, err := r.open(dir, true)
	if errors.Is(err, unix.ENOENT) && (dir == snapshotExportDirectory || dir == snapshotRestoreDirectory) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	st := r.stats[dir]
	r.inventory.dirs[dir] = RecoveryRootComponent{Path: "/" + dir, Identity: ObjectIdentity{st.Dev, st.Ino}, UID: st.Uid, GID: st.Gid, Mode: st.Mode & 07777}
	names, err := f.Readdirnames(limit + 1)
	if err != nil && err != io.EOF || len(names) > limit {
		return ErrRecoveryRequired
	}
	slices.Sort(names)
	for _, leaf := range names {
		name := dir + "/" + leaf
		var ok bool
		switch dir {
		case snapshotArtifactDirectory:
			if operationPattern.MatchString(leaf) {
				if err := r.load(name, 1); err != nil {
					return err
				}
				continue
			}
			_, _, ok = snapshotArtifactPath(name)
		case snapshotExportDirectory:
			_, _, ok = snapshotExportPath(name)
		case snapshotRestoreDirectory:
			_, ok = restoreReferenceOwner(name)
		default:
			ok = leaf == "seals.json"
		}
		if !ok {
			return &RecoveryInventoryRefusal{Reason: "unexpected_snapshot_object", Path: name}
		}
		raw, err := r.record(name)
		if err != nil {
			return err
		}
		st := r.stats[name]
		digest := sha256.Sum256(raw)
		node := RecoveryGraphNode{Path: name, Identity: ObjectIdentity{st.Dev, st.Ino}, UID: st.Uid, GID: st.Gid, Mode: st.Mode & 07777, Links: 1, Size: st.Size, ContentSHA256: hex.EncodeToString(digest[:])}
		r.inventory.files[name] = &recoveryInventoryFile{node: node, raw: raw, stat: st}

	}
	return nil
}
