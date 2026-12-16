package checkpoint

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type CollectionReceipt struct {
	ResumeDisposals []ResumeRetirementDisposalReference `json:"resume_disposals,omitempty"`
	Integrity       *DiskRecoveryEvidence               `json:"integrity,omitempty"`
	Version         int                                 `json:"version"`
	Manifest        Manifest                            `json:"manifest"`
	Ownership       Ownership                           `json:"ownership"`
	CollectedAt     time.Time                           `json:"collected_at"`
}
type collectionInode struct {
	Device uint64 `json:"device"`
	Inode  uint64 `json:"inode"`
	Bytes  int64  `json:"bytes"`
	Mode   uint32 `json:"mode"`
	UID    uint32 `json:"uid"`
	GID    uint32 `json:"gid"`
	Links  uint64 `json:"links"`
}
type collectionIntent struct {
	ResumeDisposals []ResumeRetirementDisposalReference `json:"resume_disposals,omitempty"`
	Integrity       *DiskRecoveryEvidence               `json:"integrity,omitempty"`
	Version         int                                 `json:"version"`
	Manifest        Manifest                            `json:"manifest"`
	Ownership       Ownership                           `json:"ownership"`
	Directory       collectionInode                     `json:"directory"`
	Files           [5]collectionInode                  `json:"files"`
}

var collectionNames = [5]string{RootFileName, DataFileName, MemoryFileName, StateFileName, manifestFileName}

func (r CollectionReceipt) Valid() bool {
	if r.Version == 2 && r.Integrity != nil {
		return false
	}
	for _, ref := range r.ResumeDisposals {
		if r.CollectedAt.Before(ref.DisposedAt) {
			return false
		}
	}
	return (r.Integrity == nil || r.Integrity.ValidFor(r.Manifest)) && collectionVersionValid(r.Version, r.Manifest, r.Ownership, r.ResumeDisposals) && r.Manifest.Valid() && r.Ownership.valid(r.Manifest) && r.Ownership.Phase == "retired" && !r.CollectedAt.IsZero() && r.CollectedAt.Location() == time.UTC && !r.CollectedAt.Before(r.Manifest.CreatedAt)
}
func (i collectionIntent) valid() bool {
	return i.validWithOwner(uint32(os.Geteuid()), uint32(os.Getegid()))
}
func (i collectionIntent) validWithOwner(uid, gid uint32) bool {
	if i.Version == 2 && i.Integrity != nil {
		return false
	}
	if (i.Integrity != nil && !i.Integrity.ValidFor(i.Manifest)) || !collectionVersionValid(i.Version, i.Manifest, i.Ownership, i.ResumeDisposals) || !i.Manifest.Valid() || !i.Ownership.valid(i.Manifest) || i.Ownership.Phase != "retired" || i.Directory.Inode == 0 {
		return false
	}
	if i.Directory.Mode != unix.S_IFDIR|0700 || i.Directory.UID != uid || i.Directory.GID != gid {
		return false
	}
	for index, item := range artifactList(i.Manifest) {
		if i.Files[index].Bytes != item.artifact.Bytes {
			return false
		}
	}
	manifestBytes, err := json.Marshal(i.Manifest.Canonical())
	if err != nil || i.Files[4].Bytes != int64(len(manifestBytes)) {
		return false
	}
	for _, v := range i.Files {
		if v.Inode == 0 || v.Bytes <= 0 || v.Mode != unix.S_IFREG|0600 || v.UID != uid || v.GID != gid || v.Links != 1 {
			return false
		}
	}
	return true
}
func readCollectionJSON(root int, name string, out any) (bool, error) {
	b, e := readStoreFile(root, name, 128<<10)
	if errors.Is(e, unix.ENOENT) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	if e = decodeCollectionJSON(b, out); e != nil {
		return false, e
	}
	return true, nil
}

// decodeCollectionJSON accepts exactly the bytes writeCollectionJSON wrote:
// no unknown fields, canonical encoding, one trailing newline.
func decodeCollectionJSON(b []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil {
		return ErrRecoveryRequired
	}
	want, e := json.Marshal(out)
	if e != nil || !bytes.Equal(b, append(want, '\n')) {
		return ErrRecoveryRequired
	}
	return nil
}

// Publish immutable metadata by link, never overwrite an existing intent/receipt.
func writeCollectionJSON(root int, name string, v any) error {
	b, e := json.Marshal(v)
	if e != nil {
		return e
	}
	b = append(b, '\n')
	var random [16]byte
	if _, e = rand.Read(random[:]); e != nil {
		return e
	}
	temp := ".checkpoint-collection-" + hex.EncodeToString(random[:])
	fd, e := unix.Openat(root, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return e
	}
	f := os.NewFile(uintptr(fd), temp)
	defer f.Close()
	defer unix.Unlinkat(root, temp, 0)
	if e = f.Chmod(0600); e != nil {
		return e
	}
	if n, e := durableWriter(f, "metadata-temp:"+name).Write(b); e != nil {
		return e
	} else if n != len(b) {
		return io.ErrShortWrite
	}
	if e = syncFile(f, "metadata-temp:"+name); e != nil {
		return e
	}
	boundaryFault("metadata-temp-synced:" + name)
	// Receipt staging and fsync can outlive the earlier absence check.
	if id, receipt := strings.CutSuffix(name, ".collected.json"); receipt {
		if err := requirePayloadAbsent(root, id); err != nil {
			return err
		}
	}
	if e = namespaceOp("link", "metadata-record:"+name, func() error { return unix.Linkat(root, temp, root, name, 0) }); e != nil {
		return e
	}
	boundaryFault("metadata-linked:" + name)
	if e = namespaceOp("unlink", "metadata-temp:"+name, func() error { return unix.Unlinkat(root, temp, 0) }); e != nil {
		return e
	}
	boundaryFault("metadata-temp-unlinked:" + name)
	return syncDir(root, "metadata-root:"+name)
}
func collectionStat(fd int) (collectionInode, error) {
	var st unix.Stat_t
	if e := unix.Fstat(fd, &st); e != nil {
		return collectionInode{}, e
	}
	return collectionInode{Device: uint64(st.Dev), Inode: st.Ino, Bytes: st.Size, Mode: uint32(st.Mode), UID: st.Uid, GID: st.Gid, Links: uint64(st.Nlink)}, nil
}
func readCollectionLocked(root int, id, pin string) (CollectionReceipt, bool, error) {
	var r CollectionReceipt
	if !storeID.MatchString(id) || !storeHash.MatchString(pin) {
		return r, false, ErrInvalid
	}
	ok, e := readCollectionJSON(root, id+".collected.json", &r)
	if e != nil || !ok {
		return r, ok, e
	}
	if !r.Valid() || r.Manifest.CheckpointID != id || r.Manifest.SHA256() != pin {
		return CollectionReceipt{}, false, ErrRecoveryRequired
	}
	if r.Integrity != nil {
		if _, e := validateIntegrityProvenance(root, r.Manifest, *r.Integrity); e != nil {
			return CollectionReceipt{}, false, e
		}
	}
	o, exists, e := readOwnership(root, r.Manifest)
	if e != nil || !exists || !sameCollectionOwnership(o, r.Ownership) {
		return CollectionReceipt{}, false, ErrRecoveryRequired
	}
	var st unix.Stat_t
	if e = unix.Fstatat(root, id, &st, unix.AT_SYMLINK_NOFOLLOW); e != unix.ENOENT {
		return CollectionReceipt{}, false, ErrRecoveryRequired
	}
	return r, true, nil
}
func sameCollectionOwnership(a, b Ownership) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}
func (s *Reader) ReadCollectionMetadata(ctx context.Context, id, pin string) (CollectionReceipt, bool, error) {
	var r CollectionReceipt
	var ok bool
	e := s.withLocked(ctx, func(root int) error { var e error; r, ok, e = readCollectionLocked(root, id, pin); return e })
	return r, ok, e
}
func collectionOwnershipMetadata(root int, id, pin string) (Manifest, Ownership, bool, error) {
	if m, o, found, err := ordinaryTerminalOwnershipMetadata(root, id, pin); err != nil || found {
		return m, o, found, err
	}
	r, ok, e := readCollectionLocked(root, id, pin)
	if e != nil {
		return Manifest{}, Ownership{}, false, e
	}
	if ok {
		return r.Manifest, r.Ownership, true, nil
	}
	var in collectionIntent
	ok, e = readCollectionJSON(root, id+".collection-intent.json", &in)
	if e != nil || !ok {
		return Manifest{}, Ownership{}, false, e
	}
	if !in.valid() || in.Manifest.CheckpointID != id || in.Manifest.SHA256() != pin {
		return Manifest{}, Ownership{}, false, ErrRecoveryRequired
	}
	if e := validateDamagedCollection(root, in); e != nil {
		return Manifest{}, Ownership{}, false, e
	}
	o, exists, e := readOwnership(root, in.Manifest)
	if e != nil || !exists || !sameCollectionOwnership(o, in.Ownership) {
		return Manifest{}, Ownership{}, false, ErrRecoveryRequired
	}
	return in.Manifest, o, true, nil
}
func (s *Store) Collect(ctx context.Context, id, pin string) (CollectionReceipt, error) {
	return s.collect(ctx, id, pin, nil)
}

// hook is per-call test injection only, never configured by environment or public API.
func (s *Store) collect(ctx context.Context, id, pin string, hook func(string) error) (CollectionReceipt, error) {
	return s.collectWithIntegrity(ctx, id, pin, nil, hook)
}
func (s *Store) collectWithIntegrity(ctx context.Context, id, pin string, integrity *DiskRecoveryEvidence, hook func(string) error) (CollectionReceipt, error) {
	return s.collectWithIntegrityAndDisposals(ctx, id, pin, integrity, nil, hook)
}
func (s *Store) collectWithIntegrityAndDisposals(ctx context.Context, id, pin string, integrity *DiskRecoveryEvidence, refs []ResumeRetirementDisposalReference, hook func(string) error) (CollectionReceipt, error) {
	var result CollectionReceipt
	e := s.withOwned(ctx, func(root int) error {
		if !storeID.MatchString(id) || !storeHash.MatchString(pin) {
			return ErrInvalid
		}
		if err := requireNoExportHold(root, id); err != nil {
			return err
		}
		if r, ok, e := readCollectionLocked(root, id, pin); e != nil {
			return e
		} else if ok {
			if !sameIntegrity(r.Integrity, integrity) || !sameResumeDisposals(r.ResumeDisposals, refs) {
				return ErrConflict
			}
			// A replayed receipt may still be only in the page cache.
			result = r
			return confirmCollection(root, id, syncDir(root, "collect-replay-root"))
		}
		var in collectionIntent
		exists, e := readCollectionJSON(root, id+".collection-intent.json", &in)
		if e != nil {
			return e
		}
		if !exists {
			var m Manifest
			if integrity == nil {
				m, e = verifyLocked(ctx, root, id, pin)
			} else {
				m, e = verifyDiskRecoveryLocked(ctx, root, id, pin, *integrity)
			}
			if e != nil {
				return e
			}
			o, ok, e := readOwnership(root, m)
			if e != nil {
				return e
			}
			if !ok || o.Phase != "retired" {
				return ErrBusy
			}
			dir, e := openCheckpointDir(root, id)
			if e != nil {
				return e
			}
			defer unix.Close(dir)
			version := 1
			if len(refs) > 0 {
				version = 2
			}
			if !collectionVersionValid(version, m, o, refs) || version == 2 && integrity != nil {
				return ErrRecoveryRequired
			}
			in = collectionIntent{Version: version, Manifest: m, Ownership: o, Integrity: integrity, ResumeDisposals: append([]ResumeRetirementDisposalReference(nil), refs...)}
			in.Directory, e = collectionStat(dir)
			if e != nil {
				return e
			}
			for j, name := range collectionNames {
				f, e := openStoreFile(dir, name, 1<<50)
				if e != nil {
					return e
				}
				in.Files[j], e = collectionStat(int(f.Fd()))
				f.Close()
				if e != nil {
					return e
				}
			}
			if !in.valid() {
				return ErrRecoveryRequired
			}
			if e = ctx.Err(); e != nil {
				return e
			}
			if e = writeCollectionJSON(root, id+".collection-intent.json", in); e != nil {
				return e
			}
		} else if e = syncDir(root, "collect-replay-root"); e != nil {
			// An intent observed on replay may not be durable yet; no payload
			// unlink may become durable before it.
			return e
		}
		if !in.valid() || in.Manifest.CheckpointID != id || in.Manifest.SHA256() != pin || !sameIntegrity(in.Integrity, integrity) || !sameResumeDisposals(in.ResumeDisposals, refs) {
			return ErrRecoveryRequired
		}
		if e := validateDamagedCollection(root, in); e != nil {
			return e
		}
		o, ok, e := readOwnership(root, in.Manifest)
		if e != nil || !ok || !sameCollectionOwnership(o, in.Ownership) {
			return ErrRecoveryRequired
		}
		if e = removeCollectionPayload(ctx, root, in, hook); e != nil {
			return e
		}
		result = CollectionReceipt{Version: in.Version, ResumeDisposals: in.ResumeDisposals, Manifest: in.Manifest, Ownership: in.Ownership, CollectedAt: time.Now().UTC(), Integrity: in.Integrity}
		if !result.Valid() {
			return ErrRecoveryRequired
		}
		return confirmCollection(root, id, writeCollectionJSON(root, id+".collected.json", result))
	})
	if e != nil {
		return CollectionReceipt{}, e
	}
	return result, nil
}

func sameIntegrity(a, b *DiskRecoveryEvidence) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

// Both collectors must authenticate their own intent and ownership before
// entering this shared inode-checked deletion sequence under the owner lock.
func removeCollectionPayload(ctx context.Context, root int, in collectionIntent, hook func(string) error) error {
	id := in.Manifest.CheckpointID
	var e error
	boundary := func(name string) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if hook != nil {
			return hook(name)
		}
		return nil
	}
	if e = boundary("intent-durable"); e != nil {
		return e
	}
	dir, e := openCheckpointDir(root, id)
	if e != nil && !errors.Is(e, unix.ENOENT) {
		return e
	}
	if e == nil {
		defer unix.Close(dir)
		actual, e := collectionStat(dir)
		if e != nil || !samePublicationDirectory(actual, in.Directory) {
			return ErrRecoveryRequired
		}
		names, e := inventory(dir, 5)
		if e != nil {
			return e
		}
		allowed := map[string]int{}
		for j, name := range collectionNames {
			allowed[name] = j
		}
		// Prevalidate every surviving entry before making any further destructive progress.
		for _, name := range names {
			j, ok := allowed[name]
			if !ok {
				return ErrRecoveryRequired
			}
			f, e := openStoreFile(dir, name, in.Files[j].Bytes)
			if e != nil {
				return e
			}
			st, e := collectionStat(int(f.Fd()))
			if e == nil {
				e = verifyDamagedSurvivor(ctx, f, name, in)
			}
			f.Close()
			if e != nil || st != in.Files[j] {
				return ErrRecoveryRequired
			}
		}
		for j, name := range collectionNames {
			if e = boundary("before-unlink-" + name); e != nil {
				return e
			}
			f, e := openStoreFile(dir, name, in.Files[j].Bytes)
			if errors.Is(e, unix.ENOENT) {
				continue
			}
			if e != nil {
				return e
			}
			st, e := collectionStat(int(f.Fd()))
			if e == nil {
				e = verifyDamagedSurvivor(ctx, f, name, in)
			}
			f.Close()
			if e != nil || st != in.Files[j] {
				return ErrRecoveryRequired
			}
			if !linkedCollectionEntry(root, id, in.Directory) || !linkedCollectionEntry(dir, name, in.Files[j]) {
				return ErrRecoveryRequired
			}
			if e = namespaceOp("unlink", "collect-payload:"+name, func() error { return unix.Unlinkat(dir, name, 0) }); e != nil {
				return e
			}
			if e = syncDir(dir, "collect-payload:"+name); e != nil {
				return e
			}
			if e = boundary("after-unlink-" + name); e != nil {
				return e
			}
		}
		if e = boundary("before-rmdir"); e != nil {
			return e
		}
		if !linkedCollectionEntry(root, id, in.Directory) {
			return ErrRecoveryRequired
		}
		if e = namespaceOp("rmdir", "collect-directory", func() error { return unix.Unlinkat(root, id, unix.AT_REMOVEDIR) }); e != nil {
			return e
		}
		if e = syncDir(root, "collect-directory"); e != nil {
			return e
		}
	}
	if e = boundary("directory-absent"); e != nil {
		return e
	}
	return requirePayloadAbsent(root, id)
}

// Both newly published and replayed receipts need a final check after the
// durability barrier, while the store lock is still held. Leave published
// evidence intact if a payload name has reappeared.
func confirmCollection(root int, id string, err error) error {
	if err != nil {
		return err
	}
	return requirePayloadAbsent(root, id)
}

func requirePayloadAbsent(root int, id string) error {
	var st unix.Stat_t
	if unix.Fstatat(root, id, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
		return ErrRecoveryRequired
	}
	return nil
}

// Recheck the name after reading the payload and before removing it. The
// caller holds the exclusive owner and store locks across both operations.
func linkedCollectionEntry(parent int, name string, want collectionInode) bool {
	var st unix.Stat_t
	return unix.Fstatat(parent, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil &&
		uint64(st.Dev) == want.Device && st.Ino == want.Inode && uint32(st.Mode) == want.Mode && st.Uid == want.UID && st.Gid == want.GID &&
		(want.Mode&unix.S_IFMT == unix.S_IFDIR || st.Size == want.Bytes && uint64(st.Nlink) == want.Links)
}
