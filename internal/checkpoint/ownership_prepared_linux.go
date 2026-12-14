//go:build linux

package checkpoint

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

type preparedOwnershipFile struct {
	name string
	fd   int
	stat unix.Stat_t
}
type preparedOwnershipAction struct {
	ctx      context.Context
	receipt  UnlaunchedResumeRetirement
	response chan preparedOwnershipResult
}
type preparedOwnershipResult struct {
	owner Ownership
	err   error
}

// PreparedUnlaunchedRetirement holds the artifact store lock and verified payload
// descriptors. Commit only revalidates identity/metadata, never repeats slow hashes.
type PreparedUnlaunchedRetirement struct {
	actions chan preparedOwnershipAction
	done    chan struct{}
	cancel  context.CancelFunc
	once    sync.Once
}

func (p *PreparedUnlaunchedRetirement) Close() { p.once.Do(p.cancel); <-p.done }
func (p *PreparedUnlaunchedRetirement) Commit(ctx context.Context, r UnlaunchedResumeRetirement) (Ownership, error) {
	a := preparedOwnershipAction{ctx: ctx, receipt: r, response: make(chan preparedOwnershipResult, 1)}
	select {
	case p.actions <- a:
	case <-p.done:
		return Ownership{}, ErrRecoveryRequired
	case <-ctx.Done():
		return Ownership{}, ctx.Err()
	}
	select {
	case out := <-a.response:
		return out.owner, out.err
	case <-p.done:
		select {
		case out := <-a.response:
			return out.owner, out.err
		default:
			return Ownership{}, ErrRecoveryRequired
		}
	case <-ctx.Done():
		return Ownership{}, ctx.Err()
	}
}
func preparedStatEqual(a, b unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Nlink == b.Nlink && a.Uid == b.Uid && a.Gid == b.Gid && a.Size == b.Size && a.Mtim == b.Mtim && a.Ctim == b.Ctim
}
func (s *Store) PrepareUnlaunchedRetirement(ctx context.Context, m Manifest, expected Ownership) (*PreparedUnlaunchedRetirement, error) {
	if !expected.ValidFor(m) || expected.Phase != "resume_claimed" {
		return nil, ErrInvalid
	}
	work, cancel := context.WithCancel(ctx)
	p := &PreparedUnlaunchedRetirement{actions: make(chan preparedOwnershipAction), done: make(chan struct{}), cancel: cancel}
	ready := make(chan error, 1)
	go func() {
		defer close(p.done)
		sent := false
		err := s.withOwned(work, func(root int) error {
			if err := requireNoExportHold(root, m.CheckpointID); err != nil {
				return err
			}
			dir, e := openCheckpointDir(root, m.CheckpointID)
			if e != nil {
				return e
			}
			defer unix.Close(dir)
			// CKP-110: as verifyLocked, the provenance record must exist and
			// bind the exact directory and object identities; a missing one
			// (deleted, or legacy) is refused.
			pub, provenance, e := readProvenance(root, m.CheckpointID, m.SHA256())
			if e != nil {
				return e
			}
			if !provenance {
				return ErrRecoveryRequired
			}
			if st, e := collectionStat(dir); e != nil || !samePublicationDirectory(st, pub.Directory) {
				return ErrRecoveryRequired
			}
			files := []preparedOwnershipFile{}
			defer func() {
				for _, f := range files {
					unix.Close(f.fd)
				}
			}()
			names, e := inventory(dir, 5)
			if e != nil || len(names) != 5 {
				return ErrStore
			}
			for i, item := range append(artifactList(m), artifactItem{manifestFileName, Artifact{}}) {
				fd, e := unix.Openat(dir, item.name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
				if e != nil {
					return e
				}
				var before, after unix.Stat_t
				if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Nlink != 1 || before.Uid != uint32(os.Geteuid()) || before.Mode&0777 != 0600 {
					unix.Close(fd)
					return ErrStore
				}
				files = append(files, preparedOwnershipFile{item.name, fd, before})
				if st, e := collectionStat(fd); e != nil || st != pub.Files[i] {
					return ErrRecoveryRequired
				}
				if item.name == manifestFileName {
					// Read the held descriptor, not the name: its identity is
					// the one checked above (CKP-110).
					raw := make([]byte, MaxManifestBytes+1)
					n := 0
					for n < len(raw) {
						k, e := unix.Pread(fd, raw[n:], int64(n))
						if e == unix.EINTR {
							continue
						}
						if e != nil {
							return e
						}
						if k == 0 {
							break
						}
						n += k
					}
					if n > MaxManifestBytes || int64(n) != before.Size {
						return ErrStore
					}
					actual, e := DecodeManifest(raw[:n])
					if e != nil || actual.SHA256() != m.SHA256() {
						return ErrStore
					}
				} else {
					f := os.NewFile(uintptr(fd), item.name)
					dup, e := unix.Dup(fd)
					if e != nil {
						return e
					}
					files[len(files)-1].fd = dup
					h := sha256.New()
					n, e := io.CopyBuffer(h, ctxReader{work, io.LimitReader(f, item.artifact.Bytes+1)}, make([]byte, 64<<10))
					f.Close()
					if e != nil {
						return e
					}
					if n != item.artifact.Bytes || hex.EncodeToString(h.Sum(nil)) != item.artifact.SHA256 {
						return ErrStore
					}
					fd = dup
				}
				if unix.Fstat(fd, &after) != nil || !preparedStatEqual(before, after) {
					return ErrStore
				}
			}
			owner, ok, e := readOwnership(root, m)
			if e != nil || !ok {
				return ErrConflict
			}
			// A readable record that is not the expected one is the only
			// typed refusal (CKP-103): the caller may durably refuse the
			// command. It still matches ErrConflict.
			if !sameOwnership(owner, expected) {
				return ErrOwnershipMismatch
			}
			ready <- nil
			sent = true
			select {
			case <-work.Done():
				return work.Err()
			case action := <-p.actions:
				var result preparedOwnershipResult
				result.err = func() error {
					if err := requireNoExportHold(root, m.CheckpointID); err != nil {
						return err
					}
					if e := work.Err(); e != nil {
						return e
					}
					if e := action.ctx.Err(); e != nil {
						return e
					}
					// The commit can run long after preparation; the owner lock
					// must still be held when the ownership record is replaced.
					if e := s.owner.verify(s.parentDev, s.parentIno); e != nil {
						return e
					}
					reopened, e := OpenReader(s.rootPath)
					if e != nil {
						return e
					}
					defer reopened.Close()
					var named, held unix.Stat_t
					if unix.Fstat(reopened.fd, &named) != nil || unix.Fstat(root, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
						return ErrStore
					}
					if unix.Fstatat(root, m.CheckpointID, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || unix.Fstat(dir, &held) != nil || named.Dev != held.Dev || named.Ino != held.Ino {
						return ErrStore
					}
					if privateDirectory(root) != nil || privateDirectory(dir) != nil {
						return ErrStore
					}
					names, e := inventory(dir, 5)
					if e != nil || len(names) != 5 {
						return ErrStore
					}
					for _, f := range files {
						if unix.Fstat(f.fd, &held) != nil || unix.Fstatat(dir, f.name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || !preparedStatEqual(f.stat, held) || !preparedStatEqual(f.stat, named) {
							return ErrStore
						}
					}
					actual, ok, e := readOwnership(root, m)
					if e != nil || !ok || !sameOwnership(actual, expected) {
						return ErrConflict
					}
					next, e := actual.WithUnlaunchedRetirement(m, action.receipt)
					if e != nil {
						return e
					}
					if e = action.ctx.Err(); e != nil {
						return e
					}
					if e = writeOwnership(root, m, next); e != nil {
						return e
					}
					result.owner = next
					return nil
				}()
				action.response <- result
				return result.err
			}
		})
		if !sent {
			ready <- err
		}
	}()
	if e := <-ready; e != nil {
		cancel()
		<-p.done
		return nil, e
	}
	return p, nil
}
