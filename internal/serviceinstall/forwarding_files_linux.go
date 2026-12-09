//go:build linux

package serviceinstall

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/shapehost/shapebox/internal/guestfile"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

var forwardingFileDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

type forwardingFileIntent struct {
	Version          int       `json:"version"`
	FileID           string    `json:"file_id"`
	CommandSHA256    string    `json:"command_sha256"`
	StartOperationID string    `json:"start_operation_id"`
	StartedAt        time.Time `json:"started_at"`
	RetainUntil      time.Time `json:"retain_until"`
}

// readForwardingFileRecordAt reads the record rel below the directory
// descriptor dir (SEC-86): the record's path is still checked as before
// (rootPath), then the record is checked without following, opened once below
// the descriptor without following or blocking, and refused unless that is
// the inode the check saw.
func readForwardingFileRecordAt(dir *os.File, rel string, limit int64, value any) error {
	if e := rootPath(filepath.Join(dir.Name(), rel), false); e != nil {
		return e
	}
	var before unix.Stat_t
	e := unix.Fstatat(int(dir.Fd()), rel, &before, unix.AT_SYMLINK_NOFOLLOW)
	runtime.KeepAlive(dir)
	if e != nil {
		return e
	}
	f, e := openDrainAt(dir, rel, unix.O_RDONLY|unix.O_NONBLOCK)
	if e != nil {
		return e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return errors.New("bounded regular input required")
	}
	identity, ok := st.Sys().(*syscall.Stat_t)
	if !ok || identity.Uid != 0 || identity.Nlink != 1 || st.Mode().Perm() != 0600 || identity.Dev != before.Dev || identity.Ino != before.Ino || st.Size() <= 0 {
		return ErrRecoveryRequired
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil {
		return e
	}
	if int64(len(raw)) != st.Size() || int64(len(raw)) > limit {
		return ErrRecoveryRequired
	}
	if e = decode(raw, value); e != nil {
		return ErrRecoveryRequired
	}
	return nil
}

// Verify the whole fixed guest-file journal before skipping its subtree. This is
// read-only terminal evidence, not guest file publication or launch authority.
//
// owner is the owner directory's path and ownerDir its descriptor (the
// walk's): the journal is opened below ownerDir and every record read below
// a descriptor (SEC-86).
func forwardingGuestFilesDrained(ctx context.Context, owner string, ownerDir *os.File, history *hostruntime.CheckpointDrainHistory) error {
	if ownerDir == nil {
		// The workspace itself is named guest-files: its owner is above the
		// pinned workspace.
		return ErrRecoveryRequired
	}
	dir := filepath.Join(owner, "guest-files")
	if e := rootPath(dir, true); e != nil {
		return e
	}
	st, e := os.Lstat(dir)
	if e != nil || st.Mode().Perm() != 0700 {
		return ErrRecoveryRequired
	}
	f, e := openForwardingFileDirectory(ownerDir, "guest-files")
	if e != nil {
		return e
	}
	defer f.Close()
	entries, e := f.ReadDir(3073)
	if e != nil && !errors.Is(e, io.EOF) {
		return e
	}
	if len(entries) > 3072 {
		return ErrRecoveryRequired
	}
	records := map[string]map[string]bool{}
	for _, entry := range entries {
		if e := ctx.Err(); e != nil {
			return e
		}
		parts := strings.Split(entry.Name(), ".")
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || len(parts) != 3 || !regexpOperation.MatchString(parts[0]) || parts[2] != "json" || (parts[1] != "intent" && parts[1] != "result" && parts[1] != "expired") {
			return ErrRecoveryRequired
		}
		if records[parts[0]] == nil {
			records[parts[0]] = map[string]bool{}
		}
		records[parts[0]][parts[1]] = true
	}
	if len(records) > 1024 {
		return ErrRecoveryRequired
	}
	now := time.Now().UTC()
	var persistent *os.File
	for id, kinds := range records {
		if e := ctx.Err(); e != nil {
			return e
		}
		if !kinds["intent"] || (!kinds["result"] && !kinds["expired"]) {
			return ErrRecoveryRequired
		}
		var in forwardingFileIntent
		if readForwardingFileRecordAt(f, id+".intent.json", 65536, &in) != nil || in.Version != 1 || in.FileID != id || !forwardingFileDigest.MatchString(in.CommandSHA256) || !regexpOperation.MatchString(in.StartOperationID) || in.StartedAt.IsZero() || !in.RetainUntil.After(in.StartedAt) {
			return ErrRecoveryRequired
		}
		// These boundaries are all host clock observations. Guest result timestamps
		// may precede host intent time or exceed the host stop time due to clock skew.
		var began, ended time.Time
		if history != nil {
			op, ok := history.Operations[in.StartOperationID]
			if !ok {
				return ErrRecoveryRequired
			}
			began, ended = op.StartedAt, op.ExitedAt
		} else {
			// The stopped status is read below the persistent directory's own
			// descriptor, opened once below ownerDir: every open is one
			// component (SEC-86).
			if persistent == nil {
				if persistent, e = openDrainDirectory(ownerDir, "persistent"); e != nil {
					return ErrRecoveryRequired
				}
				defer persistent.Close()
			}
			var stopped hostruntime.PersistentStatus
			if readForwardingFileRecordAt(persistent, in.StartOperationID+".stopped.json", 1<<20, &stopped) != nil || !stopped.ValidObservation() || stopped.State != "stopped" || !stopped.Evidence.CleanupVerified || stopped.OperationID != in.StartOperationID || stopped.StoppedAt == nil {
				return ErrRecoveryRequired
			}
			began, ended = stopped.StartedAt, *stopped.StoppedAt
		}
		if began.IsZero() || !ended.After(began) || in.StartedAt.Before(began) || in.StartedAt.After(ended) {
			return ErrRecoveryRequired
		}
		if kinds["result"] {
			var result guestfile.Result
			if readForwardingFileRecordAt(f, id+".result.json", 65536, &result) != nil || !completedForwardingFile(in, result) {
				return ErrRecoveryRequired
			}
		}
		if kinds["expired"] {
			var result guestfile.Result
			if readForwardingFileRecordAt(f, id+".expired.json", 65536, &result) != nil || result.Version != 1 || result.FileID != id || result.CommandSHA256 != in.CommandSHA256 || result.Status != "rejected" || result.ErrorCode != "result_expired" || !result.StartedAt.Equal(in.StartedAt) || !result.CompletedAt.Equal(in.RetainUntil) || now.Before(in.RetainUntil) || result.Size != 0 || result.ContentSHA256 != "" || len(result.Data) != 0 {
				return ErrRecoveryRequired
			}
		}
	}
	return nil
}

// openForwardingFileDirectory opens the journal directory name below the
// owner directory's descriptor.
func openForwardingFileDirectory(owner *os.File, name string) (*os.File, error) {
	f, e := openDrainDirectory(owner, name)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, e
	}
	id, ok := st.Sys().(*syscall.Stat_t)
	if !ok || id.Uid != 0 || !st.IsDir() || st.Mode().Perm() != 0700 {
		f.Close()
		return nil, ErrRecoveryRequired
	}
	return f, nil
}
func completedForwardingFile(in forwardingFileIntent, r guestfile.Result) bool {
	if r.Version != 1 || r.FileID != in.FileID || r.CommandSHA256 != in.CommandSHA256 || r.Status != "completed" || r.ErrorCode != "" || r.StartedAt.IsZero() || r.CompletedAt.IsZero() || r.CompletedAt.Before(r.StartedAt) || r.Size < 0 || r.Size > guestfile.MaxFileBytes || len(r.Data) > guestfile.MaxFileBytes || !forwardingFileDigest.MatchString(r.ContentSHA256) {
		return false
	}
	// Put receipts intentionally omit bytes. When bytes are retained (get), verify
	// them; a zero-byte put/get must still bind the canonical empty content hash.
	if len(r.Data) > 0 || r.Size == 0 {
		return r.Size == len(r.Data) && r.ContentSHA256 == guestfile.ContentHash(r.Data)
	}
	return true
}
