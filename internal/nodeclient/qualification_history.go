package nodeclient

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// Node-local qualification history retention (docs/cp-qualification-row-
// retention.md §6 A.2). Every superseded qualification attempt is archived
// under <state>/qualification-history/<key>.json before progress is cleared.
// Before this, nothing pruned the directory, and the 1,025th archive was a
// plain error that made `node-agent run` exit: the unit crash-looped until its
// start limit, and the 1-h certificate expired (the M-B run 2 shape). The
// archive is now pruned before each new record, and a directory that is still
// full is the typed, deferred qualificationHistoryFull.
const (
	// qualificationHistoryKeepNewest archives are never pruned (#557's value).
	// The node holds only its newest key, and an operator or the lab smoke
	// reads the newest records right after a recovery.
	qualificationHistoryKeepNewest = 16
	// qualificationHistoryPruneAge is the diagnosis margin, the same 24 h as
	// the helper's journal (#557) and the control plane's rows (A.1): a
	// record written more recently is kept.
	qualificationHistoryPruneAge = 24 * time.Hour
	// qualificationHistoryPruneBatch bounds the records one archive removes,
	// because the caller holds mu. Steady state removes about one record per
	// renewal; the first renewals after an upgrade from a full REV_S3 archive
	// remove 64 each.
	qualificationHistoryPruneBatch = 64
	// qualificationHistoryCap is the backstop on records. Pruning keeps a
	// node at about one day of renewals plus the keep window (about 115); the
	// cap is met only when more than 1,024 attempts were archived within
	// 24 h.
	qualificationHistoryCap = 1024
	// qualificationHistoryRetirementReserve is the headroom above the cap for
	// the archives qualification-recover writes (explicit_retirement and
	// control_plane_pruned), so the operator's recovery is not refused by a
	// history the automatic path filled: the control plane has already
	// retired (or pruned) the attempt when the archive is written.
	qualificationHistoryRetirementReserve = 64
	// qualificationArchiveBound is the largest record.
	qualificationArchiveBound = 65536
)

type qualificationArchive struct {
	Version  int                    `json:"version"`
	NodeID   string                 `json:"node_id"`
	Reason   string                 `json:"reason"`
	Progress *qualificationProgress `json:"progress"`
	// OtherGenerationReceipt is the clean receipt of the archived operation
	// that names another host generation than its progress (see
	// otherGenerationReceipt); omitted otherwise.
	OtherGenerationReceipt *hostruntime.Receipt `json:"other_generation_receipt,omitempty"`
}

// qualificationHistoryFull is the typed refusal of an archive while the
// history holds qualificationHistoryCap records and none can be pruned yet:
// each is younger than 24 h, among the 16 newest, or the key being archived
// or the current progress's key. Nothing was archived or cleared: progress is
// kept unchanged, and the next heartbeat repeats the same archive, which
// succeeds once the oldest records are 24 h old. Like
// qualificationRecoveryRequired it is a durable local condition, not a fault
// of this process, so `run` keeps heartbeating (the control plane withholds
// readiness once the acceptance expires, and revocation still stops it)
// instead of exiting into the crash loop that ended in certificate expiry.
// The message is a constant.
type qualificationHistoryFull struct{}

func (e *qualificationHistoryFull) Error() string {
	return "qualification history full: 1,024 archived attempts and none prunable yet (each under 24 h old or among the 16 newest); progress retained, the next heartbeat repeats the archive"
}

// QualificationHistoryFull reports whether err is (or wraps) the refusal of
// an archive into a full qualification history.
func QualificationHistoryFull(err error) bool {
	var f *qualificationHistoryFull
	return errors.As(err, &f)
}

var errQualificationHistoryFull = &qualificationHistoryFull{}

// qualificationArchiveName is a record's file name; anything else in the
// directory is never pruned.
var qualificationArchiveName = regexp.MustCompile(`^[0-9a-f]{32}\.json$`)

// qualificationArchiveStaging is the prefix of a record being written. A
// staged file is never a record: one left by a crash is removed by the next
// archive. The state lock keeps every other agent process out, so no live
// writer owns it.
const qualificationArchiveStaging = ".staging-"

// qualificationArchiveOp names one filesystem mutation or barrier of the
// archive (unlink, unlink-staged, dirfsync, create, write, fsync, link,
// rename). It exists only so tests can stop the archive at an exact
// operation, as a process death or power loss would (the crash matrix).
// Production never sets qualificationArchiveHook; each step then performs
// exactly its own system call.
type qualificationArchiveOp struct {
	Kind string
	Name string // base name in the history directory ("" for the directory)
	Done bool   // false before the operation runs, true after it ran
}

// qualificationArchiveHook is test-only fault injection. A non-nil result
// before an operation suppresses it; after it, replaces its result. The
// archive returns that error at once, with no cleanup step, so the directory
// is exactly what a process death at that operation leaves.
var qualificationArchiveHook func(qualificationArchiveOp) error

func archiveStep(kind, name string, run func() error) error {
	if qualificationArchiveHook == nil {
		return run()
	}
	if e := qualificationArchiveHook(qualificationArchiveOp{Kind: kind, Name: name}); e != nil {
		return e
	}
	e := run()
	if h := qualificationArchiveHook(qualificationArchiveOp{Kind: kind, Name: name, Done: true}); h != nil {
		return h
	}
	return e
}

// Exclusive immutable history precedes clearing progress. A prior identical
// record is replayable; any different record blocks advancement.
func (c *Client) archiveQualification(p *qualificationProgress, reason string) error {
	return c.archiveQualificationWith(p, reason, nil)
}

// archiveQualificationWith archives p with, when set, the clean receipt the
// helper journaled for p's operation on another host generation: evidence
// that the operation finished and was cleaned up, which progress itself
// cannot hold. Without it the record is byte-identical to archiveQualification's.
// The caller holds mu.
//
// Crash safety: a record is published only whole. It is staged under a
// temporary name, fsynced, then linked to its final name (link refuses an
// existing name) and the directory is fsynced. A process death or power loss
// at any step leaves the record either absent or complete, and the next
// archive of the same progress (which is still installed, because progress is
// cleared only after this returns) completes it. Pruning only unlinks whole
// records, each removal is atomic, and the directory is fsynced after the
// removals and before the new record is written, so a crash leaves every
// record either old (still present, unchanged) or gone. A record that an
// earlier release's in-place write left incomplete (a strict prefix of the
// same bytes) is replaced atomically by rename.
func (c *Client) archiveQualificationWith(p *qualificationProgress, reason string, otherGeneration *hostruntime.Receipt) error {
	if !qualificationHex32.MatchString(p.Key) {
		return errors.New("invalid archive identity")
	}
	data, e := json.Marshal(qualificationArchive{Version: 1, NodeID: c.state.NodeID, Reason: reason, Progress: p, OtherGenerationReceipt: otherGeneration})
	if e != nil {
		return e
	}
	if len(data) > qualificationArchiveBound {
		return errors.New("qualification archive exceeds bound")
	}
	if e = stateDirectoryCurrent(c.cfg.StateDirectory); e != nil {
		return e
	}
	dir := filepath.Join(c.cfg.StateDirectory, "qualification-history")
	created := false
	if e = os.Mkdir(dir, 0700); e == nil {
		created = true
	} else if !os.IsExist(e) {
		return e
	}
	st, e := os.Lstat(dir)
	if e != nil {
		return e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 || st.Mode().Perm() != 0700 || !ok || owner.Uid != uint32(os.Geteuid()) {
		return errUnsafeQualificationDirectory
	}
	if created {
		if e = syncQualificationDir(c.cfg.StateDirectory); e != nil {
			return e
		}
	}
	current := ""
	if q := c.state.Qualification; q != nil {
		current = q.Key
	}
	// The prune never removes the record of the key being archived, so it
	// runs first for a replay too, which also removes a staged file the
	// interrupted archive left.
	count, e := pruneQualificationHistory(dir, time.Now(), p.Key, current)
	if e != nil {
		return e
	}
	name := p.Key + ".json"
	path := filepath.Join(dir, name)
	existing, record, e := readQualificationArchiveRecord(path)
	if e != nil {
		return e
	}
	if record != nil {
		defer record.Close()
		if bytes.Equal(existing, data) {
			// A replay (a crash after the archive, before progress was
			// cleared): make it durable through the descriptor it was read
			// from and accept it.
			return syncQualificationArchive(dir, record)
		}
		if len(existing) < len(data) && bytes.HasPrefix(data, existing) {
			return publishQualificationArchive(dir, name, data, true)
		}
		return errors.New("qualification history collision; retained for inspection")
	}
	limit := qualificationHistoryCap
	if reason == "explicit_retirement" || reason == "control_plane_pruned" {
		limit += qualificationHistoryRetirementReserve
	}
	if count >= limit {
		return errQualificationHistoryFull
	}
	return publishQualificationArchive(dir, name, data, false)
}

// readQualificationArchiveRecord reads the record at path, if there is one,
// through a no-follow, non-blocking descriptor and returns that descriptor
// open (nil when the record is absent); the caller closes it.
func readQualificationArchiveRecord(path string) ([]byte, *os.File, error) {
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if errors.Is(e, syscall.ENOENT) {
		return nil, nil, nil
	}
	if e != nil {
		return nil, nil, e
	}
	f := os.NewFile(uintptr(fd), path)
	st, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, nil, e
	}
	owner, ok := st.Sys().(*syscall.Stat_t)
	if !st.Mode().IsRegular() || st.Mode().Perm() != 0600 || !ok || owner.Uid != uint32(os.Geteuid()) || st.Size() > qualificationArchiveBound {
		f.Close()
		return nil, nil, errUnsafeQualificationRecord
	}
	b, e := io.ReadAll(io.LimitReader(f, qualificationArchiveBound+1))
	if e != nil {
		f.Close()
		return nil, nil, e
	}
	return b, f, nil
}

// syncQualificationArchive makes a replayed record durable through the
// descriptor it was read from (SEC-65): the record is never re-opened by
// path, so one exchanged after the read is neither followed nor waited on.
func syncQualificationArchive(dir string, record *os.File) error {
	if e := archiveStep("fsync", filepath.Base(record.Name()), record.Sync); e != nil {
		return e
	}
	return archiveStep("dirfsync", "", func() error { return syncQualificationDir(dir) })
}

// publishQualificationArchive writes data whole under name: staged, fsynced,
// then linked (a new record, refused if the name exists) or renamed over an
// incomplete earlier record (replace), and the directory fsynced. A staged
// file left by a failure is not removed here: the next archive removes it.
func publishQualificationArchive(dir, name string, data []byte, replace bool) error {
	var b [8]byte
	if _, e := rand.Read(b[:]); e != nil {
		return e
	}
	staged := qualificationArchiveStaging + hex.EncodeToString(b[:])
	stagedPath := filepath.Join(dir, staged)
	var fd int
	e := archiveStep("create", staged, func() error {
		var e error
		fd, e = syscall.Open(stagedPath, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0600)
		return e
	})
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), stagedPath)
	e = archiveStep("write", staged, func() error { _, e := f.Write(data); return e })
	if e == nil {
		e = archiveStep("fsync", staged, f.Sync)
	}
	if c := f.Close(); e == nil {
		e = c
	}
	if e != nil {
		return e
	}
	final := filepath.Join(dir, name)
	if replace {
		e = archiveStep("rename", name, func() error { return os.Rename(stagedPath, final) })
	} else {
		e = archiveStep("link", name, func() error { return os.Link(stagedPath, final) })
		if e == nil {
			e = archiveStep("unlink-staged", staged, func() error { return os.Remove(stagedPath) })
		}
	}
	if e != nil {
		return e
	}
	return archiveStep("dirfsync", "", func() error { return syncQualificationDir(dir) })
}

// pruneQualificationHistory removes staged files left by a crash, then at
// most qualificationHistoryPruneBatch records, oldest first, that meet all of
// the design's keep-rules (§6 A.2):
//   - its record was written more than 24 h before now (its modification
//     time);
//   - it is not among the 16 newest records (by modification time, then
//     name);
//   - it is not the record of the key being archived (an identical replay
//     must still succeed);
//   - it is not the record of the current progress's key.
//
// Only a regular 0600 file of this user with a record's name is ever removed;
// any other entry is kept and counted. The directory is fsynced after the
// removals. It returns the number of entries left, staged files excluded.
func pruneQualificationHistory(dir string, now time.Time, archiving, current string) (int, error) {
	entries, e := os.ReadDir(dir)
	if e != nil {
		return 0, e
	}
	type record struct {
		name string
		at   time.Time
	}
	var records []record
	removed, count := false, 0
	uid := uint32(os.Geteuid())
	for _, entry := range entries {
		n := entry.Name()
		info, e := entry.Info()
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if e != nil {
			return 0, e
		}
		owner, ok := info.Sys().(*syscall.Stat_t)
		ours := info.Mode().IsRegular() && info.Mode().Perm() == 0600 && ok && owner.Uid == uid
		if strings.HasPrefix(n, qualificationArchiveStaging) && ours {
			if e = archiveStep("unlink-staged", n, func() error { return os.Remove(filepath.Join(dir, n)) }); e != nil && !errors.Is(e, os.ErrNotExist) {
				return 0, e
			}
			removed = true
			continue
		}
		count++
		if ours && qualificationArchiveName.MatchString(n) {
			records = append(records, record{name: n, at: info.ModTime()})
		}
	}
	sort.Slice(records, func(i, j int) bool {
		if !records[i].at.Equal(records[j].at) {
			return records[i].at.After(records[j].at)
		}
		return records[i].name > records[j].name
	})
	if len(records) > qualificationHistoryKeepNewest {
		records = records[qualificationHistoryKeepNewest:]
	} else {
		records = nil
	}
	cutoff := now.Add(-qualificationHistoryPruneAge)
	pruned := 0
	// Oldest first.
	for i := len(records) - 1; i >= 0 && pruned < qualificationHistoryPruneBatch; i-- {
		r := records[i]
		key := strings.TrimSuffix(r.name, ".json")
		if key == archiving || key == current || !r.at.Before(cutoff) {
			continue
		}
		if e = archiveStep("unlink", r.name, func() error { return os.Remove(filepath.Join(dir, r.name)) }); e != nil && !errors.Is(e, os.ErrNotExist) {
			return 0, e
		}
		removed = true
		pruned++
		count--
	}
	if removed {
		if e = archiveStep("dirfsync", "", func() error { return syncQualificationDir(dir) }); e != nil {
			return 0, e
		}
	}
	return count, nil
}

// syncQualificationDir opens path as a directory only: one replaced by a
// FIFO or another file is refused (ENOTDIR), never opened or waited on.
func syncQualificationDir(path string) error {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	return f.Sync()
}
