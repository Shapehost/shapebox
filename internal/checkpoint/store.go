package checkpoint

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var ErrInvalid = errors.New("invalid checkpoint request")
var ErrConflict = errors.New("checkpoint identity conflict")

// ErrOwnershipMismatch reports that a prepared unlaunched retirement found a
// readable ownership record different from the expected one. It wraps
// ErrConflict, so every existing ErrConflict check still matches it.
var ErrOwnershipMismatch = fmt.Errorf("%w: ownership differs from expected", ErrConflict)
var ErrRecoveryRequired = errors.New("checkpoint store requires exact protected artifacts")
var ErrBusy = errors.New("checkpoint resource busy")
var ErrStore = ErrRecoveryRequired
var storeID = regexp.MustCompile(`^[0-9a-f]{32}$`)
var storeHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
var orphanTemp = regexp.MustCompile(`^\.checkpoint-(owner|collection)-[0-9a-f]{32}$`)

// linkedRecord names every record writeCollectionJSON publishes by link.
var linkedRecord = regexp.MustCompile(`^[0-9a-f]{32}\.(provenance|collection-intent|collected|export-hold)\.json$`)

// faultBoundary is test-only process-death injection at durable step
// boundaries. It is nil in production and is never configured from the
// environment or any public API; tests set it only inside a child process.
var faultBoundary func(string)

func boundaryFault(name string) {
	if faultBoundary != nil {
		faultBoundary(name)
	}
}

const manifestFileName = "manifest.json"

type Sources struct{ Root, Data, Memory, State io.Reader }

// Reader is a checkpoint store handle with only the read and verification
// methods. It serves accounting and recovery discovery that may run without the
// owner workspace lock. OpenReader returns it.
type Reader struct {
	rootPath  string
	fd        int
	parentDev uint64
	parentIno uint64
	gate      chan struct{}
	closeMu   sync.Mutex
	closed    bool
}

// Store is a checkpoint store handle bound to the owner workspace lock. Every
// method that changes durable store state is defined on Store, not Reader, so
// code that does not hold an OwnerLock cannot compile a mutation (CKP-16).
type Store struct {
	*Reader
	owner OwnerLock
}

// Open opens the store at root for mutation. owner must prove the exclusive
// owner lock on root's parent directory (the owner workspace).
func Open(root string, owner OwnerLock) (*Store, error) {
	r, e := OpenReader(root)
	if e != nil {
		return nil, e
	}
	if e = owner.verify(r.parentDev, r.parentIno); e != nil {
		r.Close()
		return nil, e
	}
	return &Store{Reader: r, owner: owner}, nil
}

// OpenReader opens the store at root for reading only.
func OpenReader(root string) (*Reader, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return nil, ErrStore
	}
	fd, e := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	var parent, st unix.Stat_t
	if e = unix.Fstat(fd, &st); e != nil {
		unix.Close(fd)
		return nil, e
	}
	parts := strings.Split(strings.TrimPrefix(root, "/"), "/")
	for _, part := range parts {
		if part == "" {
			unix.Close(fd)
			return nil, ErrStore
		}
		parent = st
		next, e := unix.Openat(fd, part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		unix.Close(fd)
		if e != nil {
			return nil, e
		}
		fd = next
		if unix.Fstat(fd, &st) != nil || st.Uid != 0 && st.Uid != uint32(os.Geteuid()) || st.Mode&0022 != 0 {
			unix.Close(fd)
			return nil, ErrStore
		}
	}
	if e = privateDirectory(fd); e != nil {
		unix.Close(fd)
		return nil, e
	}
	return &Reader{rootPath: root, fd: fd, parentDev: uint64(parent.Dev), parentIno: uint64(parent.Ino), gate: make(chan struct{}, 1)}, nil
}
func (s *Reader) Close() error {
	s.gate <- struct{}{}
	defer func() { <-s.gate }()
	s.closeMu.Lock()
	defer s.closeMu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	return unix.Close(s.fd)
}

// withOwned is withLocked for mutations: it re-proves the owner lock after the
// store lock is taken and before anything in the store directory changes,
// including the orphan-temporary sweep, so a store that outlives its owner
// lock leaves the directory untouched.
func (s *Store) withOwned(ctx context.Context, fn func(int) error) error {
	if readOnly(ctx) {
		// A diagnosis context (ReadOnlyContext) never reaches a mutation.
		return ErrRecoveryRequired
	}
	return s.Reader.withLockedAfter(ctx, func() error { return s.owner.verify(s.parentDev, s.parentIno) }, fn)
}

type readOnlyKey struct{}

// ReadOnlyContext marks ctx for a read-only damage admission (CKP-117,
// docs/design/checkpoint-damaged-recovery.md §2.1): every store read under
// it leaves orphan temporaries in place, as DiagnoseDamage does, and every
// store mutation refuses before it takes the store lock. It can only remove
// a write, never add one; a read that the missing sweep makes fail stays
// refused.
func ReadOnlyContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, readOnlyKey{}, true)
}

func readOnly(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(readOnlyKey{}).(bool)
	return v
}

// withLocked runs fn under the exclusive store lock. Readers also sweep orphan
// temporaries (see sweepOrphanTemps): it repairs dead-writer debris that reads
// would otherwise refuse, under the same store lock every writer holds, and
// never changes a durable record.
func (s *Reader) withLocked(ctx context.Context, fn func(int) error) error {
	return s.withLockedAfter(ctx, nil, fn)
}

// withLockedAfter is withLocked with check, when set, run after the store lock
// is taken and before the sweep and fn.
func (s *Reader) withLockedAfter(ctx context.Context, check func() error, fn func(int) error) error {
	return s.withStoreLock(ctx, check, true, fn)
}

// withLockedNoSweep takes the store lock like withLocked but leaves orphan
// temporaries in place: a diagnosis (CKP-10 S1) changes nothing at all,
// including the residue of a writer that died.
func (s *Reader) withLockedNoSweep(ctx context.Context, fn func(int) error) error {
	return s.withStoreLock(ctx, nil, false, fn)
}

func (s *Reader) withStoreLock(ctx context.Context, check func() error, sweep bool, fn func(int) error) error {
	if ctx == nil {
		return ErrStore
	}
	select {
	case s.gate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-s.gate }()
	if s.closed {
		return ErrStore
	}
	if e := privateDirectory(s.fd); e != nil {
		return e
	}
	for {
		if e := ctx.Err(); e != nil {
			return e
		}
		e := unix.Flock(s.fd, unix.LOCK_EX|unix.LOCK_NB)
		if e == nil {
			break
		}
		if e != unix.EWOULDBLOCK && e != unix.EAGAIN {
			return e
		}
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	defer unix.Flock(s.fd, unix.LOCK_UN)
	if check != nil {
		if e := check(); e != nil {
			return e
		}
	}
	if sweep && !readOnly(ctx) {
		if e := sweepOrphanTemps(s.fd); e != nil {
			return e
		}
	}
	return fn(s.fd)
}

// sweepOrphanTemps removes random-named ownership/metadata temporaries left by
// a writer that died before its rename, or after linking a metadata record but
// before unlinking the temporary name. Every writer holds the exclusive store
// lock for the whole write, so a temporary observed under the lock is never in
// use. Removing an unrenamed owner temporary keeps the previous durable record;
// removing a linked metadata temporary restores the single link that readers
// require without changing the record's bytes. Anything else carrying these
// names fails closed: a non-regular or foreign object, group/other permission
// bits, an owner temporary with a second link (owners are renamed, never
// linked), or a metadata temporary whose second link is not a metadata record
// in this store directory.
func sweepOrphanTemps(root int) error {
	fd, e := unix.Openat(root, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), "checkpoint-store-sweep")
	var orphans, records []string
	for {
		// Stream the listing so the sweep adds no new store-size limit.
		names, e := f.Readdirnames(256)
		for _, name := range names {
			if orphanTemp.MatchString(name) {
				orphans = append(orphans, name)
			} else if linkedRecord.MatchString(name) {
				records = append(records, name)
			}
		}
		if e != nil && e != io.EOF {
			f.Close()
			return e
		}
		if e == io.EOF || len(names) == 0 {
			break
		}
	}
	f.Close()
	if len(orphans) == 0 {
		return nil
	}
	for _, name := range orphans {
		var st unix.Stat_t
		if e = unix.Fstatat(root, name, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
			return e
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0077 != 0 || st.Uid != uint32(os.Geteuid()) || st.Nlink < 1 || st.Nlink > 2 {
			return ErrRecoveryRequired
		}
		record := ""
		if st.Nlink == 2 {
			if !strings.HasPrefix(name, ".checkpoint-collection-") {
				return ErrRecoveryRequired
			}
			for _, candidate := range records {
				var rt unix.Stat_t
				if unix.Fstatat(root, candidate, &rt, unix.AT_SYMLINK_NOFOLLOW) == nil && rt.Dev == st.Dev && rt.Ino == st.Ino && rt.Mode&unix.S_IFMT == unix.S_IFREG {
					record = candidate
					break
				}
			}
			if record == "" {
				return ErrRecoveryRequired
			}
		}
		if e = namespaceOp("unlink", "sweep-unlink", func() error { return unix.Unlinkat(root, name, 0) }); e != nil {
			return e
		}
		if record != "" {
			var rt unix.Stat_t
			if e = unix.Fstatat(root, record, &rt, unix.AT_SYMLINK_NOFOLLOW); e != nil {
				return e
			}
			if rt.Dev != st.Dev || rt.Ino != st.Ino || rt.Nlink != 1 {
				return ErrRecoveryRequired
			}
		}
	}
	return syncDir(root, "sweep-root")
}
func privateDirectory(fd int) error {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&07777 != 0700 || st.Uid != uint32(os.Geteuid()) {
		return ErrStore
	}
	return nil
}
func openCheckpointDir(rootFD int, id string) (int, error) {
	if !storeID.MatchString(id) {
		return -1, ErrStore
	}
	fd, e := unix.Openat(rootFD, id, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if e != nil {
		return -1, e
	}
	if e = privateDirectory(fd); e != nil {
		unix.Close(fd)
		return -1, e
	}
	return fd, nil
}
func readStoreFile(dir int, name string, max int64) ([]byte, error) {
	f, e := openStoreFile(dir, name, max)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(b)) > max {
		return nil, ErrStore
	}
	return b, nil
}
func openStoreFile(dir int, name string, max int64) (*os.File, error) {
	fd, e := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Uid != uint32(os.Geteuid()) || st.Nlink != 1 || st.Size < 0 || st.Size > max {
		unix.Close(fd)
		return nil, ErrStore
	}
	return os.NewFile(uintptr(fd), name), nil
}
func inventory(dir int, max int) ([]string, error) {
	fd, e := unix.Openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), "checkpoint-directory")
	defer f.Close()
	names, e := f.Readdirnames(max + 1)
	if e != nil && e != io.EOF {
		return nil, e
	}
	if len(names) > max {
		return nil, ErrStore
	}
	return names, nil
}
func manifestBytes(m Manifest) ([]byte, error) {
	if !m.Valid() {
		return nil, ErrStore
	}
	b, e := json.Marshal(m.Canonical())
	if e != nil || len(b) > 64<<10 {
		return nil, ErrStore
	}
	return b, nil
}
func verifyLocked(ctx context.Context, rootFD int, id, pin string) (Manifest, error) {
	if err := requireNoExportHold(rootFD, id); err != nil {
		return Manifest{}, err
	}
	return verifyPayloadLocked(ctx, rootFD, id, pin)
}

// An exact export replay must verify the payload while its hold exists.
func verifyPayloadLocked(ctx context.Context, rootFD int, id, pin string) (Manifest, error) {
	var zero Manifest
	if !storeID.MatchString(id) || !storeHash.MatchString(pin) {
		return zero, ErrStore
	}
	// A durable terminal collection intent permanently closes payload readiness,
	// including the interval before its first unlink. Ownership remains authentic.
	for _, suffix := range []string{".ordinary-collection-intent.json", ".ordinary-collected.json"} {
		var st unix.Stat_t
		if err := unix.Fstatat(rootFD, id+suffix, &st, unix.AT_SYMLINK_NOFOLLOW); err != unix.ENOENT {
			return zero, ErrRecoveryRequired
		}
	}
	dir, e := openCheckpointDir(rootFD, id)
	if e != nil {
		return zero, e
	}
	defer unix.Close(dir)
	// CKP-110: the provenance record must exist, be valid and name the exact
	// directory and object identities read below. A content-identical
	// substitution or an invalid record means something other than the store
	// wrote under its directory. A missing record cannot be told apart from a
	// deleted one, so a legacy checkpoint published before records existed is
	// refused too (owner decision 2026-12-04). Refuse, write nothing, never
	// backfill, and leave the evidence in place for a diagnosis
	// (docs/design/checkpoint-damaged-recovery.md §6 Q9).
	p, provenance, e := readProvenance(rootFD, id, pin)
	if e != nil {
		return zero, e
	}
	if !provenance {
		return zero, ErrRecoveryRequired
	}
	sameObject := func(i int, fd int) bool {
		st, e := collectionStat(fd)
		return e == nil && st == p.Files[i]
	}
	if st, e := collectionStat(dir); e != nil || !samePublicationDirectory(st, p.Directory) {
		return zero, ErrRecoveryRequired
	}
	names, e := inventory(dir, 5)
	if e != nil || len(names) != 5 {
		return zero, ErrStore
	}
	allowed := map[string]bool{RootFileName: true, DataFileName: true, MemoryFileName: true, StateFileName: true, manifestFileName: true}
	for _, name := range names {
		if !allowed[name] {
			return zero, ErrStore
		}
	}
	mf, e := openStoreFile(dir, manifestFileName, 64<<10)
	if e != nil {
		return zero, e
	}
	if !sameObject(4, int(mf.Fd())) {
		mf.Close()
		return zero, ErrRecoveryRequired
	}
	b, e := io.ReadAll(io.LimitReader(mf, 64<<10+1))
	mf.Close()
	if e != nil || len(b) > 64<<10 {
		return zero, ErrStore
	}
	m, e := DecodeManifest(b)
	if e != nil || m.CheckpointID != id || m.SHA256() != pin {
		return zero, ErrStore
	}
	for i, item := range artifactList(m) {
		f, e := openStoreFile(dir, item.name, item.artifact.Bytes)
		if e != nil {
			return zero, e
		}
		if !sameObject(i, int(f.Fd())) {
			f.Close()
			return zero, ErrRecoveryRequired
		}
		h := sha256.New()
		n, e := io.CopyBuffer(h, ctxReader{ctx, io.LimitReader(f, item.artifact.Bytes+1)}, make([]byte, 64<<10))
		f.Close()
		if e != nil {
			return zero, e
		}
		if n != item.artifact.Bytes || hex.EncodeToString(h.Sum(nil)) != item.artifact.SHA256 {
			return zero, ErrStore
		}
	}
	if e = ctx.Err(); e != nil {
		return zero, e
	}
	return m, nil
}

type artifactItem struct {
	name     string
	artifact Artifact
}

func artifactList(m Manifest) []artifactItem {
	return []artifactItem{{RootFileName, m.Artifacts.Root}, {DataFileName, m.Artifacts.Data}, {MemoryFileName, m.Artifacts.Memory}, {StateFileName, m.Artifacts.State}}
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r ctxReader) Read(b []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	n, err := r.r.Read(b)
	// A blocked read can finish after cancellation, even with data and EOF.
	// io.Copy writes returned bytes before handling the error.
	if canceled := r.ctx.Err(); canceled != nil {
		if err != nil && err != io.EOF {
			return 0, err
		}
		return 0, canceled
	}
	return n, err
}
func (s *Reader) Verify(ctx context.Context, id, pin string) (m Manifest, err error) {
	err = s.withLocked(ctx, func(fd int) error { var e error; m, e = verifyLocked(ctx, fd, id, pin); return e })
	return
}
func (s *Store) Publish(ctx context.Context, m Manifest, src Sources) (out Manifest, err error) {
	raw, e := manifestBytes(m)
	if e != nil {
		return out, e
	}
	pin := m.SHA256()
	err = s.withOwned(ctx, func(root int) error {
		existing, e := verifyLocked(ctx, root, m.CheckpointID, pin)
		if e == nil {
			// The publish rename may be visible without its directory fsync
			// (process death, or a failed fsync whose dentry Linux may drop).
			if e = syncDir(root, "publish-replay-root"); e != nil {
				return e
			}
			out = existing
			return nil
		}
		if !errors.Is(e, unix.ENOENT) {
			return e
		}
		// ENOENT inside an existing partial directory is not permission to repair it.
		var st unix.Stat_t
		if e = unix.Fstatat(root, m.CheckpointID, &st, unix.AT_SYMLINK_NOFOLLOW); e == nil {
			return ErrStore
		} else if e != unix.ENOENT {
			return e
		}
		if e = unix.Fstatat(root, m.CheckpointID+".ownership.json", &st, unix.AT_SYMLINK_NOFOLLOW); e == nil {
			return ErrStore
		} else if e != unix.ENOENT {
			return e
		}
		if e = unix.Fstatat(root, m.CheckpointID+".provenance.json", &st, unix.AT_SYMLINK_NOFOLLOW); e == nil {
			return ErrStore
		} else if e != unix.ENOENT {
			return e
		}
		names, e := inventory(root, 4096)
		if e != nil {
			return e
		}
		for _, name := range names {
			if strings.HasPrefix(name, ".checkpoint-stage-") {
				return ErrStore
			}
		}
		var nonce [16]byte
		if _, e = rand.Read(nonce[:]); e != nil {
			return e
		}
		stage := ".checkpoint-stage-" + hex.EncodeToString(nonce[:])
		if e = namespaceOp("mkdir", "publish-stage", func() error { return unix.Mkdirat(root, stage, 0700) }); e != nil {
			return e
		}
		dir, e := unix.Openat(root, stage, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			unix.Unlinkat(root, stage, unix.AT_REMOVEDIR)
			return e
		}
		defer unix.Close(dir)
		published := false
		var created []string
		defer func() {
			if !published {
				for _, name := range created {
					unix.Unlinkat(dir, name, 0)
				}
				unix.Unlinkat(root, stage, unix.AT_REMOVEDIR)
			}
		}()
		if e = unix.Fchmod(dir, 0700); e != nil {
			return e
		}
		readers := []io.Reader{src.Root, src.Data, src.Memory, src.State}
		for i, item := range artifactList(m) {
			if e = ctx.Err(); e != nil {
				return e
			}
			if readers[i] == nil {
				return ErrStore
			}
			fd, e := unix.Openat(dir, item.name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
			if e != nil {
				return e
			}
			created = append(created, item.name)
			f := os.NewFile(uintptr(fd), item.name)
			h := sha256.New()
			n, e := io.CopyBuffer(io.MultiWriter(durableWriter(f, "publish-artifact:"+item.name), h), ctxReader{ctx, io.LimitReader(readers[i], item.artifact.Bytes+1)}, make([]byte, 64<<10))
			if e == nil && (n != item.artifact.Bytes || hex.EncodeToString(h.Sum(nil)) != item.artifact.SHA256) {
				e = ErrStore
			}
			if e == nil {
				e = f.Chmod(0600)
			}
			if e == nil {
				e = syncFile(f, "publish-artifact:"+item.name)
			}
			ce := f.Close()
			if e == nil {
				e = ce
			}
			if e != nil {
				return e
			}
		}
		boundaryFault("publish-artifacts-synced")
		if e = ctx.Err(); e != nil {
			return e
		}
		fd, e := unix.Openat(dir, manifestFileName, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if e != nil {
			return e
		}
		created = append(created, manifestFileName)
		f := os.NewFile(uintptr(fd), manifestFileName)
		n, e := durableWriter(f, "publish-manifest").Write(raw)
		if e == nil && n != len(raw) {
			e = io.ErrShortWrite
		}
		if e == nil {
			e = f.Chmod(0600)
		}
		if e == nil {
			e = syncFile(f, "publish-manifest")
		}
		ce := f.Close()
		if e == nil {
			e = ce
		}
		if e != nil {
			return e
		}
		boundaryFault("publish-manifest-synced")
		if e = syncDir(dir, "publish-stage"); e != nil {
			return e
		}
		boundaryFault("publish-stage-synced")
		if e = ctx.Err(); e != nil {
			return e
		}
		// Provenance is durable before publication. An orphaned record after a crash
		// fences this ID; replay must never adopt an unpublished directory.
		if e = publishProvenance(root, dir, m); e != nil {
			return e
		}
		if e = ctx.Err(); e != nil {
			return e
		}
		boundaryFault("publish-provenance-durable")
		if e = namespaceOp("rename", "publish-directory", func() error { return publishDirectory(root, stage, m.CheckpointID) }); e != nil {
			return e
		}
		published = true
		boundaryFault("publish-renamed")
		if e = syncDir(root, "publish-root"); e != nil {
			return e
		}
		out = m.Canonical()
		return nil
	})
	return
}
