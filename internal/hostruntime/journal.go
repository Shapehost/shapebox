package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

var ErrInvalid = errors.New("invalid smoke request")
var ErrBusy = errors.New("smoke busy")
var ErrRecoveryRequired = errors.New("smoke recovery required")
var ErrGenerationConflict = errors.New("smoke host generation conflict; new operation required")
var ErrProfileConflict = errors.New("smoke profile conflict")
var operationPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

type intent struct {
	GenerationSHA256 string    `json:"generation_sha256,omitempty"`
	OperationID      string    `json:"operation_id"`
	ProfileSHA256    string    `json:"profile_sha256"`
	StartedAt        time.Time `json:"started_at"`
}

func Run(ctx context.Context, p Profile, id string) (Receipt, error) {
	if !operationPattern.MatchString(id) {
		return Receipt{}, ErrInvalid
	}
	if e := validateProfile(ctx, p); e != nil {
		return Receipt{}, e
	}
	return run(ctx, p, id, LinuxRunner{}, observeHostGeneration)
}
func run(ctx context.Context, p Profile, id string, runner Runner, observe func(context.Context, Profile) (HostGeneration, error)) (Receipt, error) {
	var empty Receipt
	if !operationPattern.MatchString(id) {
		return empty, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return empty, e
	}
	fd, e := syscall.Open(p.Workspace, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return empty, e
	}
	defer syscall.Close(fd)
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return empty, ErrBusy
	}
	defer syscall.Flock(fd, syscall.LOCK_UN)
	if e := recoveryAdmissionFence(p); e != nil {
		return empty, e
	}
	hash := profileHash(p)
	generation, e := observe(ctx, p)
	if e != nil {
		return empty, e
	}
	if !generation.valid() || generation.ProfileSHA256 != hash || !sameRuntimeProfile(generation.RuntimeProfile, p.RuntimeProfile) || generation.RuntimeProfileSHA256 != p.RuntimeProfileSHA256 {
		return empty, ErrInvalid
	}
	generationHash := generation.hash()
	dir := filepath.Join(p.Workspace, "operations")
	created := false
	if e = os.Mkdir(dir, 0700); e == nil {
		created = true
		if e = syncDir(p.Workspace); e != nil {
			return empty, e
		}
	} else if !os.IsExist(e) {
		return empty, e
	}
	journal, e := scanJournal(ctx, dir, created, true, journalScopeOf(p))
	if e != nil {
		return empty, e
	}

	if _, ok := journal.Fences[id]; ok {
		return empty, ErrFenced
	}
	if r, ok := journal.Receipts[id]; ok {
		if r.ProfileSHA256 != hash {
			return empty, ErrProfileConflict
		}
		if r.Version != 2 || r.GenerationSHA256 != generationHash {
			return empty, ErrGenerationConflict
		}
		if e = syncDir(dir); e != nil {
			return empty, e
		}
		return r, nil
	}
	i := intent{OperationID: id, ProfileSHA256: hash, StartedAt: time.Now().UTC(), GenerationSHA256: generationHash}
	if e = writeExclusive(dir, id+".intent.json", i); e != nil {
		return empty, e
	}
	runCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	evidence, runErr := runner.Run(runCtx, p, id)
	after, generationErr := observe(ctx, p)
	if generationErr != nil || !after.valid() || after.hash() != generationHash {
		runErr = errors.Join(runErr, ErrGenerationConflict)
	}
	r := Receipt{Version: 2, HostGeneration: &generation, GenerationSHA256: generationHash, Scope: "linux_smoke_only", OperationID: id, ProfileSHA256: hash, StartedAt: i.StartedAt, CompletedAt: time.Now().UTC(), Evidence: evidence}
	limits := runtimeCgroupLimits(generation.EffectiveRuntimeProfile())
	r.Success = evidence.Storage.Passed() && evidence.CgroupLimits["memory.max"] == limits["memory.max"] && evidence.CgroupLimits["cpu.max"] == limits["cpu.max"] && evidence.CgroupLimits["pids.max"] == limits["pids.max"] && (!p.RestrictedNetwork || evidence.Network.Passed()) && evidence.VMState == "Running" && evidence.GuestBootID != "" && runErr == nil && evidence.GuestReady && evidence.BlockProbeVerified && evidence.CleanupVerified && evidence.CgroupVerified && evidence.NetworkNamespaceVerified && evidence.ChrootVerified && evidence.RuntimeUID == p.UID && evidence.SeccompMode == 2
	if !r.Success {
		r.ErrorCode = "smoke_failed"
	}
	if !evidence.CleanupVerified {
		return r, ErrRecoveryRequired
	}
	if e = writeExclusive(dir, id+".receipt.json", r); e != nil {
		return r, e
	}
	return r, nil
}
func ownedByCurrentUser(s os.FileInfo) bool {
	st, ok := s.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid())
}
func journalRecordFile(s os.FileInfo) bool {
	return s.Mode().IsRegular() && s.Mode().Perm() == 0600 && s.Size() <= 65536 && ownedByCurrentUser(s)
}
func readJournal(path string) ([]byte, error) { return readJournalMode(path, true) }

// readJournalMode with durable=true is a durability statement about the record
// it returns: the file's bytes are fsynced and so is the directory entry that
// names it. A writer that died (or whose fsync failed) between creating or
// renaming the record and fsyncing its directory leaves a name that only the
// page cache knows; a replay that trusted it without the directory barrier
// could report success, launch or delete, and a power cut would then remove
// the record it acted on. A failed fsync is returned, never retried here.
func readJournalMode(path string, durable bool) ([]byte, error) {
	b, e := readJournalFile(path, durable)
	if e != nil || !durable {
		return b, e
	}
	if e = syncDir(filepath.Dir(path)); e != nil {
		return nil, e
	}
	return b, nil
}

// readJournalFile fsyncs only the file's data when durable is set; callers
// reading a whole directory issue one directory barrier themselves.
//
// The record is opened once, without following a final symlink and without
// blocking, and the descriptor must be the inode the checks saw (SEC-65): a
// record replaced between the check and the open by a symlink, FIFO or other
// file is refused, never followed, read or waited on.
func readJournalFile(path string, durable bool) ([]byte, error) {
	s, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !journalRecordFile(s) {
		return nil, ErrRecoveryRequired
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(e, syscall.ELOOP) {
		return nil, ErrRecoveryRequired
	}
	if e != nil {
		return nil, e
	}
	defer f.Close()
	opened, e := f.Stat()
	if e != nil {
		return nil, e
	}
	if !os.SameFile(s, opened) || !journalRecordFile(opened) {
		return nil, ErrRecoveryRequired
	}
	b, e := io.ReadAll(io.LimitReader(f, 65537))
	if e != nil {
		return nil, e
	}
	if len(b) > 65536 {
		return nil, ErrRecoveryRequired
	}
	if !durable {
		return b, nil
	}
	if e = durableSyncFile(f, "read:"+filepath.Base(path)); e != nil {
		return nil, e
	}
	return b, nil
}

// syncDir opens path as a directory only: a directory replaced by a FIFO or
// another file is refused (ENOTDIR) rather than opened or waited on.
func syncDir(path string) error {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	defer f.Close()
	return durableSyncDirFile(f, "dir:"+filepath.Base(path))
}

// writeExclusive publishes an immutable record in place with O_EXCL.
// Exclusive files intentionally remain on write/sync failure; the next
// invocation fails closed. A failed write or data fsync truncates the file to
// zero bytes first: after a failed fsync Linux may have dropped the dirty
// pages while the page cache still returns the full bytes, and a later fsync
// of the same inode reports success. Without the truncation a replay that
// compares bytes (or fsyncs on read) would accept a record that was never
// durable. An empty record never decodes, so every reader fails closed.
func writeExclusive(dir, name string, value any) error {
	b, e := json.Marshal(value)
	if e != nil {
		return e
	}
	var f *os.File
	e = durableNamespace("create", "exclusive:"+name, func() error {
		var err error
		f, err = os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		return err
	})
	if e != nil {
		if f != nil {
			f.Close()
		}
		return e
	}
	poison := func(e error) error {
		if te := durableTruncate(f, 0, "poison:"+name); te != nil {
			// Cannot empty it: remove the name instead, so a replay rewrites
			// the record rather than trusting unflushed bytes.
			e = errors.Join(e, te, durableNamespace("unlink", "poison:"+name, func() error { return os.Remove(filepath.Join(dir, name)) }))
		}
		f.Close()
		return e
	}
	if _, e = durableWriter(f, "exclusive:"+name).Write(b); e != nil {
		return poison(e)
	}
	if e = durableSyncFile(f, "exclusive:"+name); e != nil {
		return poison(e)
	}
	if e = f.Close(); e != nil {
		return e
	}
	return syncDir(dir)
}

type journalRecords struct {
	Receipts map[string]Receipt
	Fences   map[string]FenceReceipt
	// Retiring names the receipts whose intent is gone: the committed
	// midpoint of a qualification history prune (see
	// qualification_history_retention.go). A receipt is only ever written
	// after its intent was durable, and the intent records nothing the
	// receipt does not (operation, profile, generation, start), so a lone
	// receipt is complete evidence of a finished operation and is returned
	// like any other. An intent without its receipt is still an unfinished
	// operation and still fails the scan. Only a laneJournal scan accepts
	// lone receipts; in every other journal one still fails the scan.
	Retiring map[string]bool
}

// journalScope names whose smoke journal a scan reads.
type journalScope int

const (
	// smokeJournal is a standalone smoke profile's journal, including the
	// legacy root journal <root>/operations a qualification lane replaced.
	// No prune edits it, so a receipt without its intent there is damage and
	// fails the scan, as it always did.
	smokeJournal journalScope = iota
	// laneJournal is the qualification lane journal
	// <root>/qualification/operations, the only journal the history prune
	// edits. A lone receipt there is the prune's committed midpoint.
	laneJournal
)

// journalScopeOf is the scope of p's own journal (<p.Workspace>/operations).
// Only the lane profile built by qualificationLaneProfile (or the recovery
// source's identical reconstruction) carries qualificationNetwork; a profile
// read from disk never does, because the field is not serialized.
func journalScopeOf(p Profile) journalScope {
	if p.qualificationNetwork {
		return laneJournal
	}
	return smokeJournal
}

func scanJournal(ctx context.Context, dir string, allowEmpty, durable bool, scope journalScope) (*journalRecords, error) {
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || !ownedByCurrentUser(st) {
		return nil, ErrRecoveryRequired
	}
	entries, e := os.ReadDir(dir)
	if e != nil {
		return nil, e
	}
	if (!allowEmpty && len(entries) == 0) || len(entries) > 2048 {
		return nil, ErrRecoveryRequired
	}
	receipts := map[string]Receipt{}
	fences := map[string]FenceReceipt{}
	intents := map[string]intent{}
	for _, entry := range entries {
		if e := ctx.Err(); e != nil {
			return nil, e
		}
		name := entry.Name()
		var key string
		if strings.HasSuffix(name, ".fence.json") {
			key = strings.TrimSuffix(name, ".fence.json")
			var f FenceReceipt
			b, e := readJournalFile(filepath.Join(dir, name), durable)
			if e != nil || decode(b, &f) != nil || !f.Valid() || f.OperationID != key {
				return nil, ErrRecoveryRequired
			}
			fences[key] = f
		} else if strings.HasSuffix(name, ".intent.json") {
			key = strings.TrimSuffix(name, ".intent.json")
			var i intent
			b, e := readJournalFile(filepath.Join(dir, name), durable)
			if e != nil || decode(b, &i) != nil || i.OperationID != key || !operationPattern.MatchString(key) || !digestPattern.MatchString(i.ProfileSHA256) || i.StartedAt.IsZero() {
				return nil, ErrRecoveryRequired
			}
			intents[key] = i
		} else if strings.HasSuffix(name, ".receipt.json") {
			key = strings.TrimSuffix(name, ".receipt.json")
			var r Receipt
			b, e := readJournalFile(filepath.Join(dir, name), durable)
			if e != nil || decode(b, &r) != nil || r.OperationID != key || !operationPattern.MatchString(key) || (r.Version != 1 && r.Version != 2) || r.Scope != "linux_smoke_only" || r.Ready || !r.Evidence.CleanupVerified || !digestPattern.MatchString(r.ProfileSHA256) || r.StartedAt.IsZero() || !r.CompletedAt.After(r.StartedAt) {
				return nil, ErrRecoveryRequired
			}
			if r.Version == 2 && (r.HostGeneration == nil || !r.HostGeneration.valid() || r.GenerationSHA256 != r.HostGeneration.hash() || r.ProfileSHA256 != r.HostGeneration.ProfileSHA256) {
				return nil, ErrRecoveryRequired
			}
			if r.Version == 1 && (r.HostGeneration != nil || r.GenerationSHA256 != "") {
				return nil, ErrRecoveryRequired
			}
			receipts[key] = r
		} else {
			return nil, ErrRecoveryRequired
		}
	}
	// A durable scan fsyncs each record as it reads it and then the directory
	// once, after every name it vouches for was read: the same guarantee as
	// readJournalMode per record, without one directory fsync per record (on
	// ext4 every directory fsync forces a full journal commit).
	if durable && len(entries) > 0 {
		if e := syncDir(dir); e != nil {
			return nil, e
		}
	}
	for key, i := range intents {
		r, ok := receipts[key]
		if !ok || r.ProfileSHA256 != i.ProfileSHA256 || !r.StartedAt.Equal(i.StartedAt) || r.GenerationSHA256 != i.GenerationSHA256 {
			return nil, ErrRecoveryRequired
		}
	}
	retiring := map[string]bool{}
	for key := range receipts {
		if _, ok := intents[key]; !ok {
			if scope != laneJournal {
				return nil, ErrRecoveryRequired
			}
			retiring[key] = true
		}
	}

	for key := range fences {
		if _, ok := intents[key]; ok {
			return nil, ErrRecoveryRequired
		}
		if _, ok := receipts[key]; ok {
			return nil, ErrRecoveryRequired
		}
	}
	return &journalRecords{receipts, fences, retiring}, nil
}
