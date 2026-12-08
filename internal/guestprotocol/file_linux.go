//go:build linux

package guestprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/guestfile"
	"golang.org/x/sys/unix"
)

// This journal is an at-most-once mechanism, not a security boundary against
// guest root. It deliberately retains payload-free tombstones until disk deletion.
const fileJournalLimit = 4096
const fileResolve = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV

type fileEngine struct {
	root string
	now  func() time.Time
	// A test-only fault boundary. Production never supplies a hook.
	fault func(string) error
}
type fileIntent struct {
	Version          int       `json:"version"`
	FileID           string    `json:"file_id"`
	CommandSHA256    string    `json:"command_sha256"`
	StartedAt        time.Time `json:"started_at"`
	PayloadExpiresAt time.Time `json:"payload_expires_at"`
	StagingDevice    uint64    `json:"staging_device,omitempty"`
	StagingInode     uint64    `json:"staging_inode,omitempty"`
}
type fileRecord struct {
	Intent fileIntent        `json:"intent"`
	Result *guestfile.Result `json:"result,omitempty"`
}

// HandleFile performs one immutable file operation. A durable intent without a
// result is UNKNOWN, never permission to retry a read or publish another file.
func HandleFile(ctx context.Context, command guestfile.Command) guestfile.Result {
	return (&fileEngine{root: "/data", now: time.Now}).handle(ctx, command)
}

// SweepGuestFiles removes expired cached bytes while retaining tombstones.
// Call at startup and periodically for physical expiry; serving also checks TTL.
// Context is checked between filesystem calls. A regular-file read/fsync already
// in the kernel cannot be forcibly canceled; transport timeout means UNKNOWN.
func SweepGuestFiles(ctx context.Context, now time.Time) error {
	e := &fileEngine{root: "/data", now: func() time.Time { return now }}
	root, journal, workspace, err := e.open(ctx)
	if err != nil {
		return err
	}
	defer unix.Close(root)
	defer unix.Close(journal)
	defer unix.Close(workspace)
	return e.sweep(ctx, journal, workspace, now)
}

func (e *fileEngine) point(name string) error {
	if e.fault != nil {
		return e.fault(name)
	}
	return nil
}
func openFileAt(dir int, name string, flags int, mode uint32) (int, error) {
	return unix.Openat2(dir, name, &unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC | unix.O_NOFOLLOW), Mode: uint64(mode), Resolve: fileResolve})
}
func regular(fd int, limit int64) error {
	var s unix.Stat_t
	if err := unix.Fstat(fd, &s); err != nil {
		return err
	}
	if s.Mode&unix.S_IFMT != unix.S_IFREG || s.Nlink != 1 {
		return errFileRegular
	}
	if s.Size < 0 || s.Size > limit {
		return errFileLarge
	}
	return nil
}

// Name/inode checks prevent accidentally deleting a replaced staging file.
// Linux offers no conditional unlink-by-inode; guest root can still race these
// checks and is explicitly outside this journal's trust boundary.
var fileRecordID = regexp.MustCompile(`^[0-9a-f]{32}$`)
var filePendingName = regexp.MustCompile(`^[0-9a-f]{32}\.pending$`)

func privateStat(fd int) (unix.Stat_t, error) {
	var s unix.Stat_t
	if err := unix.Fstat(fd, &s); err != nil {
		return s, err
	}
	if s.Mode&unix.S_IFMT != unix.S_IFREG || s.Nlink != 1 || s.Mode&0777 != 0600 || s.Uid != uint32(os.Geteuid()) {
		return s, unix.EPERM
	}
	return s, nil
}
func matchOwned(dir int, name string, owned unix.Stat_t) error {
	var current unix.Stat_t
	if err := unix.Fstatat(dir, name, &current, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if current.Dev != owned.Dev || current.Ino != owned.Ino || current.Mode&unix.S_IFMT != unix.S_IFREG || current.Nlink != 1 || current.Mode&0777 != 0600 || current.Uid != owned.Uid {
		return unix.EPERM
	}
	return nil
}
func unlinkOwned(dir int, name string, owned unix.Stat_t) error {
	if err := matchOwned(dir, name, owned); err != nil {
		return err
	}
	return unix.Unlinkat(dir, name, 0)
}

var errFileRegular = errors.New("not regular")
var errFileLarge = errors.New("too large")

func (e *fileEngine) open(ctx context.Context) (root, journal, workspace int, err error) {
	root, journal, workspace = -1, -1, -1
	if err = ctx.Err(); err != nil {
		return
	}
	defer func() {
		if err != nil {
			for _, fd := range []int{workspace, journal, root} {
				if fd >= 0 {
					unix.Close(fd)
				}
			}
		}
	}()
	anchor, x := unix.Open("/", unix.O_DIRECTORY|unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if x != nil {
		err = x
		return
	}
	defer unix.Close(anchor)
	// The /data mount itself is permitted; crossing mounts beneath it is not.
	root, err = unix.Openat2(anchor, strings.TrimPrefix(filepath.Clean(e.root), "/"), &unix.OpenHow{Flags: unix.O_DIRECTORY | unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return
	}
	for _, entry := range []struct {
		name string
		mode uint32
	}{{".agents-cloud-file", 0700}, {"workspace", 0755}} {
		if err = ctx.Err(); err != nil {
			return
		}
		x = unix.Mkdirat(root, entry.name, entry.mode)
		if x != nil && !errors.Is(x, unix.EEXIST) {
			err = x
			return
		}
	}
	if err = ctx.Err(); err != nil {
		return
	}
	if err = unix.Fsync(root); err != nil {
		return
	}
	journal, err = openFileAt(root, ".agents-cloud-file", unix.O_DIRECTORY|unix.O_RDONLY, 0)
	if err != nil {
		return
	}
	var s unix.Stat_t
	if err = unix.Fstat(journal, &s); err != nil {
		return
	}
	if s.Uid != uint32(os.Geteuid()) || s.Mode&0777 != 0700 {
		err = unix.EPERM
		return
	}
	// flock the directory itself: no replaceable lock file and no leaked lock FD.
	for {
		err = unix.Flock(journal, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) {
			return
		}
		select {
		case <-ctx.Done():
			err = ctx.Err()
			return
		case <-time.After(5 * time.Millisecond):
		}
	}
	workspace, err = openFileAt(root, "workspace", unix.O_DIRECTORY|unix.O_RDONLY, 0)
	return
}

func readRecord(dir int, name string) (fileRecord, error) {
	var r fileRecord
	fd, err := openFileAt(dir, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return r, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if err = regular(fd, guestfile.MaxEnvelopeBytes+2048); err != nil {
		return r, err
	}
	var st unix.Stat_t
	if err = unix.Fstat(fd, &st); err != nil {
		return r, err
	}
	if st.Uid != uint32(os.Geteuid()) || st.Mode&0777 != 0600 {
		return r, unix.EPERM
	}
	raw, err := io.ReadAll(io.LimitReader(f, guestfile.MaxEnvelopeBytes+2049))
	if err != nil {
		return r, err
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&r); err != nil {
		return r, err
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return r, errors.New("trailing record")
	}
	if r.Intent.Version != 1 || name != r.Intent.FileID+".json" || !fileRecordID.MatchString(r.Intent.FileID) || len(r.Intent.CommandSHA256) != 64 || r.Intent.StartedAt.IsZero() || !r.Intent.PayloadExpiresAt.After(r.Intent.StartedAt) {
		return r, errors.New("invalid record")
	}
	return r, nil
}

func (e *fileEngine) persist(ctx context.Context, dir int, r fileRecord, first bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if len(raw) > guestfile.MaxEnvelopeBytes+2048 {
		return errFileLarge
	}
	name := r.Intent.FileID + ".json"
	tmp := r.Intent.FileID + ".pending"
	fd, err := openFileAt(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	owned, err := privateStat(fd)
	if err != nil {
		f.Close()
		return err
	}
	defer func() { f.Close(); _ = unlinkOwned(dir, tmp, owned) }()
	if err = ctx.Err(); err != nil {
		return err
	}
	if _, err = f.Write(raw); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = matchOwned(dir, tmp, owned); err != nil {
		return err
	}
	if first {
		err = unix.Renameat2(dir, tmp, dir, name, unix.RENAME_NOREPLACE)
	} else {
		err = unix.Renameat2(dir, tmp, dir, name, 0)
	}
	if err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return unix.Fsync(dir)
}

func (e *fileEngine) sweep(ctx context.Context, dir, workspace int, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Re-open rather than dup: directory iteration offsets must not be shared.
	fd, err := openFileAt(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "journal")
	defer f.Close()
	names, err := f.Readdirnames(fileJournalLimit*2 + 1)
	if err != nil && err != io.EOF {
		return err
	}
	if len(names) > fileJournalLimit*2 {
		return errors.New("journal capacity")
	}
	// Clear uncommitted writes before an expired result needs the same temp name.
	sort.Slice(names, func(i, j int) bool {
		return strings.HasSuffix(names[i], ".pending") && !strings.HasSuffix(names[j], ".pending")
	})
	count := 0
	for _, name := range names {
		if err := e.point("sweep_record"); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if strings.HasSuffix(name, ".pending") {
			if !filePendingName.MatchString(name) {
				return unix.EPERM
			}
			fd, x := openFileAt(dir, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
			if x != nil {
				return x
			}
			x = regular(fd, guestfile.MaxEnvelopeBytes+2048)
			owned, metaErr := privateStat(fd)
			unix.Close(fd)
			if x != nil {
				return x
			}
			if metaErr != nil {
				return metaErr
			}
			if x = ctx.Err(); x != nil {
				return x
			}
			if x = unlinkOwned(dir, name, owned); x != nil {
				return x
			}
			if x = ctx.Err(); x != nil {
				return x
			}
			if x = unix.Fsync(dir); x != nil {
				return x
			}
			continue
		}
		if !strings.HasSuffix(name, ".json") {
			return errors.New("unknown journal entry")
		}
		count++
		if count > fileJournalLimit {
			return errors.New("journal capacity")
		}
		r, err := readRecord(dir, name)
		if err != nil {
			return err
		}
		// A prior incomplete publication is never retried. Remove only its bounded
		// private staging inode; the destination, if already published, is untouched.
		tmp := ".agents-cloud-" + r.Intent.FileID + ".tmp"
		staged, x := openFileAt(workspace, tmp, unix.O_RDONLY|unix.O_NONBLOCK, 0)
		if x == nil {
			x = regular(staged, guestfile.MaxFileBytes)
			owned, metaErr := privateStat(staged)
			unix.Close(staged)
			if x != nil {
				return x
			}
			if metaErr != nil {
				return metaErr
			}
			if r.Intent.StagingInode == 0 || owned.Ino != r.Intent.StagingInode || uint64(owned.Dev) != r.Intent.StagingDevice {
				return unix.EPERM
			}
			if x = ctx.Err(); x != nil {
				return x
			}
			if x = unlinkOwned(workspace, tmp, owned); x != nil {
				return x
			}
			if x = ctx.Err(); x != nil {
				return x
			}
			if x = unix.Fsync(workspace); x != nil {
				return x
			}
		} else if !errors.Is(x, unix.ENOENT) {
			return x
		}
		if !now.Before(r.Intent.PayloadExpiresAt) && r.Result != nil && r.Result.ErrorCode != "result_expired" {
			r.Result = &guestfile.Result{Version: 1, FileID: r.Intent.FileID, CommandSHA256: r.Intent.CommandSHA256, Status: "rejected", ErrorCode: "result_expired", StartedAt: r.Intent.StartedAt, CompletedAt: now.UTC()}
			if err = e.persist(ctx, dir, r, false); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *fileEngine) handle(parent context.Context, c guestfile.Command) guestfile.Result {
	hash, err := c.SHA256()
	out := guestfile.Result{Version: 1, FileID: c.FileID, CommandSHA256: hash, Status: "rejected", ErrorCode: "invalid_command", CompletedAt: e.now().UTC()}
	if err != nil {
		return out
	}
	ctx, cancel := context.WithTimeout(parent, time.Duration(c.TimeoutMS)*time.Millisecond)
	defer cancel()
	unknown := func(code string) guestfile.Result {
		out.Status = "unknown"
		out.ErrorCode = code
		out.Data = nil
		out.Size = 0
		out.ContentSHA256 = ""
		out.CompletedAt = e.now().UTC()
		return out
	}
	root, journal, workspace, err := e.open(ctx)
	if err != nil {
		out.ErrorCode = fileError(err)
		return out
	}
	defer unix.Close(root)
	defer unix.Close(journal)
	defer unix.Close(workspace)
	if err = e.sweep(ctx, journal, workspace, e.now()); err != nil {
		return unknown(fileError(err))
	}
	name := c.FileID + ".json"
	old, err := readRecord(journal, name)
	if err == nil {
		if old.Intent.CommandSHA256 != hash {
			out.ErrorCode = "conflict"
			return out
		}
		out.StartedAt = old.Intent.StartedAt
		if !e.now().Before(old.Intent.PayloadExpiresAt) {
			out.ErrorCode = "result_expired"
			return out
		}
		if old.Result == nil {
			return unknown("intent_without_result")
		}
		if old.Result.ValidateFor(c) != nil {
			return unknown("io_failed")
		}
		return *old.Result
	}
	if !errors.Is(err, unix.ENOENT) {
		return unknown("io_failed")
	}
	if c.ValidateAt(e.now()) != nil {
		return out
	}
	fd, err := openFileAt(journal, ".", unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return unknown("io_failed")
	}
	dir := os.NewFile(uintptr(fd), "journal")
	names, readErr := dir.Readdirnames(fileJournalLimit*2 + 1)
	dir.Close()
	if readErr != nil && readErr != io.EOF {
		return unknown("io_failed")
	}
	count := 0
	for _, name := range names {
		if strings.HasSuffix(name, ".json") {
			count++
		}
	}
	if count >= fileJournalLimit {
		out.ErrorCode = "busy"
		return out
	}
	out.StartedAt = e.now().UTC()
	record := fileRecord{Intent: fileIntent{Version: 1, FileID: c.FileID, CommandSHA256: hash, StartedAt: out.StartedAt, PayloadExpiresAt: c.PayloadExpiresAt()}}
	if err = e.persist(ctx, journal, record, true); err != nil {
		return unknown(fileError(err))
	}
	if err = e.point("after_intent"); err != nil {
		return unknown("interrupted")
	}
	if ctx.Err() != nil {
		out.ErrorCode = fileError(ctx.Err())
	} else if c.Action == guestfile.ActionPut {
		err = e.put(ctx, workspace, c, func(st unix.Stat_t) error {
			record.Intent.StagingDevice = uint64(st.Dev)
			record.Intent.StagingInode = st.Ino
			return e.persist(ctx, journal, record, false)
		})
		if errors.Is(err, errFileAmbiguous) {
			return unknown("outcome_unknown")
		}
		if err == nil {
			out.Status = "completed"
			out.ErrorCode = ""
			out.Size = c.Size
			out.ContentSHA256 = c.ContentSHA256
		} else {
			out.ErrorCode = fileError(err)
		}
	} else {
		data, err := e.get(ctx, workspace, c.Name)
		if err == nil {
			out.Status = "completed"
			out.ErrorCode = ""
			out.Data = data
			out.Size = len(data)
			out.ContentSHA256 = guestfile.ContentHash(data)
		} else {
			out.ErrorCode = fileError(err)
		}
	}
	out.CompletedAt = e.now().UTC()
	record.Result = &out
	if e.point("before_result") != nil {
		return unknown("interrupted")
	}
	if err = e.persist(ctx, journal, record, false); err != nil {
		return unknown("outcome_unknown")
	}
	if e.point("after_result") != nil {
		return unknown("transport_lost")
	}
	return out
}

var errFileAmbiguous = errors.New("file publication durability unknown")

func (e *fileEngine) put(ctx context.Context, dir int, c guestfile.Command, stage func(unix.Stat_t) error) error {
	// Hidden temporary names cannot collide with any valid caller basename.
	tmp := ".agents-cloud-" + c.FileID + ".tmp"
	fd, err := openFileAt(dir, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	owned, err := privateStat(fd)
	if err != nil {
		f.Close()
		return err
	}
	defer func() { f.Close(); _ = unlinkOwned(dir, tmp, owned) }()
	if err = stage(owned); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = e.point("put_write"); err != nil {
		return err
	}
	if _, err = f.Write(c.Data); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = e.point("put_fsync"); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = regular(fd, guestfile.MaxFileBytes); err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err = e.point("before_rename"); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = matchOwned(dir, tmp, owned); err != nil {
		return err
	}
	if err = unix.Renameat2(dir, tmp, dir, c.Name, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	if e.point("after_rename") != nil || ctx.Err() != nil {
		return errFileAmbiguous
	}
	if matchOwned(dir, c.Name, owned) != nil {
		return errFileAmbiguous
	}
	if err = unix.Fsync(dir); err != nil {
		return errFileAmbiguous
	}
	return nil
}
func (e *fileEngine) get(ctx context.Context, dir int, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fd, err := openFileAt(dir, name, unix.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if err = regular(fd, guestfile.MaxFileBytes); err != nil {
		return nil, err
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, guestfile.MaxFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > guestfile.MaxFileBytes {
		return nil, errFileLarge
	}
	if err = regular(fd, guestfile.MaxFileBytes); err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return data, nil
}
func fileError(err error) string {
	switch {
	case errors.Is(err, unix.EEXIST):
		return "already_exists"
	case errors.Is(err, unix.ENOENT):
		return "not_found"
	case errors.Is(err, unix.ELOOP), errors.Is(err, unix.EXDEV), errors.Is(err, unix.ENOTDIR):
		return "unsafe_path"
	case errors.Is(err, errFileRegular):
		return "not_regular"
	case errors.Is(err, errFileLarge):
		return "too_large"
	case errors.Is(err, unix.ENOSPC), errors.Is(err, unix.EDQUOT):
		return "no_space"
	case errors.Is(err, context.DeadlineExceeded):
		return "timed_out"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "io_failed"
	}
}
