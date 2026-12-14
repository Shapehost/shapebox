package checkpointpublication

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"runtime"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"golang.org/x/sys/unix"
)

// stageImport resumes under the caller's exclusive directory lock. Commit
// must durably compare and replace the independent progress pin and journal.
// An uncertain commit stops the transfer. Reopen using the authoritative pin.
// Completion requires a separate replay before sealing. No guest is launched.
func stageImport(ctx context.Context, e Evidence, b ImportBinding, dcm, local []byte, obs ImportObservation, scratch importScratch, sources [4]io.ReaderAt, commit func(previous string, next []byte) error) error {
	if commit == nil {
		return ErrImportIdentity
	}
	s, err := replayImport(ctx, e, b, dcm, local, obs, scratch)
	if err != nil {
		return err
	}
	if s.record != nil {
		return ErrImportIdentity
	}
	var p importProgress
	if err := json.Unmarshal(scratch.Progress, &p); err != nil {
		return err
	}
	defer runtime.KeepAlive(scratch.Directory)
	root := int(scratch.Directory.Fd())
	pin := scratch.ProgressSHA256
	buf := make([]byte, snapshotexport.ChunkBytes)
	position := 0
	for role, name := range [4]string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName} {
		for index, x := range s.disks[role].Extents {
			position++
			if position <= p.Completed {
				continue
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			// Replay can recover one complete unacknowledged extent. Sync it
			// before advancing the journal, without requesting or rewriting it.
			ahead := role < s.role || (role == s.role && index < s.index)
			var chunk []byte
			if !ahead {
				if sources[role] == nil {
					return ErrImportIdentity
				}
				chunk = buf[:x.Length]
				n, err := sources[role].ReadAt(chunk, x.Offset)
				if err != nil {
					return err
				}
				if n != len(chunk) {
					return io.ErrUnexpectedEOF
				}
				if err := s.write(b, index, x, chunk); err != nil {
					return err
				}
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := syncImportExtent(root, name, p, role, x, chunk); err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			p.Completed = position
			raw, err := json.Marshal(p)
			if err != nil || len(raw) > maxImportRecordBytes {
				return ErrImportIdentity
			}
			next := sumBytes(raw)
			if err := commit(pin, raw); err != nil {
				return err
			}
			pin = next
		}
	}
	return ctx.Err()
}

func syncImportExtent(root int, name string, p importProgress, role int, x snapshotexport.Extent, chunk []byte) (result error) {
	var dir, st unix.Stat_t
	if unix.Fstat(root, &dir) != nil || importID(dir) != p.Directory || dir.Mode != unix.S_IFDIR|0700 || dir.Uid != uint32(os.Geteuid()) {
		return ErrImportIdentity
	}
	fd, err := unix.Openat(root, name, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), name)
	defer func() {
		if err := file.Close(); result == nil {
			result = err
		}
	}()
	valid := func(size int64) bool {
		return unix.Fstat(fd, &st) == nil && importID(st) == p.Files[role] && st.Mode == unix.S_IFREG|0600 && st.Nlink == 1 && st.Size == size && st.Uid == dir.Uid && st.Gid == dir.Gid && st.Dev == dir.Dev
	}
	if chunk == nil && !valid(x.Offset+x.Length) {
		return ErrImportIdentity
	}
	if chunk != nil {
		if !valid(x.Offset) {
			return ErrImportIdentity
		}
		if _, err := file.WriteAt(chunk, x.Offset); err != nil {
			return err
		}
	}
	if err := file.Sync(); err != nil {
		return err
	}
	if !valid(x.Offset + x.Length) {
		return ErrImportIdentity
	}
	var named unix.Stat_t
	if unix.Fstatat(root, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || importID(named) != p.Files[role] {
		return ErrImportIdentity
	}
	return nil
}
