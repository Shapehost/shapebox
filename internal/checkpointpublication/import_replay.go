package checkpointpublication

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"runtime"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/snapshotexport"
	"golang.org/x/sys/unix"
)

// importProgress is a bounded fixture journal. Its digest must be supplied
// independently. Never deserialize a hash state or trust a saved byte offset.
type importProgress struct {
	Version    int             `json:"version"`
	Binding    ImportBinding   `json:"binding"`
	Directory  importFileID    `json:"directory"`
	Files      [4]importFileID `json:"files"`
	Completed  int             `json:"completed"`
	SealSHA256 string          `json:"seal_sha256,omitempty"`
}

type importFileID struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
}

func importID(st unix.Stat_t) importFileID { return importFileID{uint64(st.Dev), st.Ino} }

type importScratch struct {
	Directory      *os.File
	Progress, Seal []byte
	ProgressSHA256 string
}

// replayImport reads four fixed names relative to the caller's held scratch
// directory under exclusive custody. It neither owns the lock nor repairs,
// truncates or publishes files. A caller must keep custody through seal.
func replayImport(ctx context.Context, e Evidence, b ImportBinding, dcm, local []byte, obs ImportObservation, scratch importScratch) (*importStream, error) {
	return readImportScratch(ctx, e, b, dcm, local, obs, scratch, nil)
}

func readImportScratch(ctx context.Context, e Evidence, b ImportBinding, dcm, local []byte, obs ImportObservation, scratch importScratch, afterSync func() error) (*importStream, error) {
	if ctx == nil || scratch.Directory == nil {
		return nil, ErrImportIdentity
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s, err := beginImportStream(e, b, dcm, local, obs)
	if err != nil {
		return nil, err
	}
	var p importProgress
	raw := scratch.Progress
	if len(raw) > maxImportRecordBytes || sumBytes(raw) != scratch.ProgressSHA256 || json.Unmarshal(raw, &p) != nil ||
		p.Version != 1 || p.Binding != b || p.Completed < 0 {
		return nil, ErrImportIdentity
	}
	total := 0
	for _, disk := range s.disks {
		total += len(disk.Extents)
	}
	if p.Completed > total || (p.SealSHA256 != "" && p.Completed != total) {
		return nil, ErrImportIdentity
	}
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(raw, canonical) {
		return nil, ErrImportIdentity
	}
	if p.SealSHA256 != "" {
		if len(scratch.Seal) > maxImportRecordBytes || sumBytes(scratch.Seal) != p.SealSHA256 || !validImportRecord(scratch.Seal, b) {
			return nil, ErrImportIdentity
		}
	} else if scratch.Seal != nil {
		return nil, ErrImportIdentity
	}

	defer runtime.KeepAlive(scratch.Directory)
	root := int(scratch.Directory.Fd())
	var dir unix.Stat_t
	if unix.Fstat(root, &dir) != nil || dir.Mode != unix.S_IFDIR|0700 || dir.Uid != uint32(os.Geteuid()) || dir.Gid != uint32(os.Getegid()) || importID(dir) != p.Directory {
		return nil, ErrImportIdentity
	}
	names := [4]string{checkpoint.RootFileName, checkpoint.DataFileName, checkpoint.MemoryFileName, checkpoint.StateFileName}
	inventoryFD, err := unix.Openat(root, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	inventory := os.NewFile(uintptr(inventoryFD), "scratch inventory")
	entries, err := inventory.Readdirnames(len(names) + 1)
	inventory.Close()
	if err != nil || len(entries) != len(names) {
		return nil, ErrImportIdentity
	}
	var initial [4]unix.Stat_t
	buf := make([]byte, snapshotexport.ChunkBytes)
	completed := 0
	for i, name := range names {
		var named unix.Stat_t
		if unix.Fstatat(root, name, &named, unix.AT_SYMLINK_NOFOLLOW) != nil || named.Mode != unix.S_IFREG|0600 || importID(named) != p.Files[i] {
			return nil, ErrImportIdentity
		}
		fd, err := unix.Openat(root, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		file := os.NewFile(uintptr(fd), name)
		defer file.Close()
		st := &initial[i]
		if unix.Fstat(fd, st) != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != dir.Uid || st.Gid != dir.Gid || st.Nlink != 1 || st.Dev != dir.Dev ||
			importID(*st) != p.Files[i] || st.Size < 0 || st.Size > s.disks[i].Bytes {
			return nil, ErrImportIdentity
		}
		for j, x := range s.disks[i].Extents {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if x.Offset == st.Size {
				break
			}
			// A complete, independently rehashed next chunk can survive a lost
			// progress update. A torn tail or a gap never advances the stream.
			if x.Offset+x.Length > st.Size || completed > p.Completed {
				return nil, ErrImportIdentity
			}
			chunk := buf[:x.Length]
			if n, err := file.ReadAt(chunk, x.Offset); err != nil || n != len(chunk) {
				return nil, ErrImportIdentity
			}
			if err := s.write(b, j, x, chunk); err != nil {
				return nil, err
			}
			completed++
		}
		if afterSync != nil {
			if err := file.Sync(); err != nil {
				return nil, err
			}
		}
	}
	if afterSync != nil {
		if completed != p.Completed || s.role != len(s.disks) {
			return nil, ErrImportIdentity
		}
		if err := scratch.Directory.Sync(); err != nil {
			return nil, err
		}
	}
	if completed < p.Completed {
		return nil, ErrImportIdentity
	}
	// Keep the initial descriptors and metadata through the fresh target
	// observation. It can block after the last byte was verified.
	unchanged := func() bool {
		for i, name := range names {
			var now unix.Stat_t
			prev := initial[i]
			if unix.Fstatat(root, name, &now, unix.AT_SYMLINK_NOFOLLOW) != nil || importID(now) != p.Files[i] || now.Size != prev.Size ||
				now.Mtim != prev.Mtim || now.Ctim != prev.Ctim || now.Mode != prev.Mode || now.Uid != prev.Uid || now.Gid != prev.Gid || now.Nlink != 1 {
				return false
			}
		}
		var after unix.Stat_t
		if unix.Fstat(root, &after) != nil || after.Ctim != dir.Ctim || after.Mtim != dir.Mtim || after.Mode != dir.Mode || after.Uid != dir.Uid || after.Gid != dir.Gid {
			return false
		}
		return true
	}
	if !unchanged() {
		return nil, ErrImportIdentity
	}
	if p.SealSHA256 != "" {
		if completed != p.Completed || s.role != len(s.disks) {
			return nil, ErrImportIdentity
		}
		s.record = bytes.Clone(scratch.Seal)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if afterSync != nil {
		if err := afterSync(); err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		// The observer may also share the caller's journal buffers.
		if !unchanged() || !bytes.Equal(raw, canonical) || !bytes.Equal(scratch.Seal, s.record) {
			return nil, ErrImportIdentity
		}
	}
	return s, nil
}
