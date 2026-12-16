package checkpoint

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"time"
)

// OrdinaryTerminalCollectionAuthority references a separately verified launched-resume
// terminal drain and failed-copy disposal. The privileged caller verifies the full
// receipts and current resource absence; the store preserves the original owner.
type OrdinaryTerminalCollectionAuthority struct {
	Version         int       `json:"version"`
	OperationID     string    `json:"operation_id"`
	OwnershipSHA256 string    `json:"ownership_sha256"`
	RecoverySHA256  string    `json:"recovery_sha256"`
	DisposalSHA256  string    `json:"disposal_sha256"`
	TerminalAt      time.Time `json:"terminal_at"`
}

func (a OrdinaryTerminalCollectionAuthority) Valid() bool {
	return a.Version == 1 && ownerID.MatchString(a.OperationID) && ownerDigest.MatchString(a.OwnershipSHA256) && ownerDigest.MatchString(a.RecoverySHA256) && ownerDigest.MatchString(a.DisposalSHA256) && !a.TerminalAt.IsZero() && a.TerminalAt.Location() == time.UTC
}
func (a OrdinaryTerminalCollectionAuthority) ValidFor(m Manifest, o Ownership) bool {
	return a.Valid() && o.ValidFor(m) && o.Version == 1 && o.Phase == "resume_claimed" && o.Resume != nil && o.SourceExit != nil && a.OwnershipSHA256 == OwnershipSHA256(o) && !a.TerminalAt.Before(o.SourceExit.ExitedAt) && a.OperationID != o.Resume.OperationID && a.OperationID != m.Source.StartOperationID && a.OperationID != m.Source.SuspendOperationID && a.OperationID != m.Source.DiskOwnerOperationID
}

// OrdinaryTerminalCollectionReceipt retains authentic resume_claimed ownership.
// It never asserts an acknowledged resume or manufactures an ordinary exit.
type OrdinaryTerminalCollectionReceipt struct {
	Version     int                                 `json:"version"`
	Manifest    Manifest                            `json:"manifest"`
	Ownership   Ownership                           `json:"ownership"`
	Authority   OrdinaryTerminalCollectionAuthority `json:"authority"`
	CollectedAt time.Time                           `json:"collected_at"`
}
type ordinaryTerminalCollectionIntent struct {
	Version   int                                 `json:"version"`
	Manifest  Manifest                            `json:"manifest"`
	Ownership Ownership                           `json:"ownership"`
	Authority OrdinaryTerminalCollectionAuthority `json:"authority"`
	Directory collectionInode                     `json:"directory"`
	Files     [5]collectionInode                  `json:"files"`
}

func (r OrdinaryTerminalCollectionReceipt) Valid() bool {
	if r.Version != 1 || !r.Manifest.Valid() || !r.Ownership.ValidFor(r.Manifest) || !r.Authority.ValidFor(r.Manifest, r.Ownership) || r.CollectedAt.IsZero() || r.CollectedAt.Location() != time.UTC || r.CollectedAt.Before(r.Manifest.CreatedAt) {
		return false
	}
	return !r.CollectedAt.Before(r.Authority.TerminalAt)
}
func (i ordinaryTerminalCollectionIntent) valid() bool {
	return i.validWithOwner(uint32(os.Geteuid()), uint32(os.Getegid()))
}
func (i ordinaryTerminalCollectionIntent) validWithOwner(uid, gid uint32) bool {
	if i.Version != 1 || !i.Manifest.Valid() || !i.Ownership.ValidFor(i.Manifest) || !i.Authority.ValidFor(i.Manifest, i.Ownership) || i.Directory.Inode == 0 {
		return false
	}
	if i.Directory.Mode != unix.S_IFDIR|0700 || i.Directory.UID != uid || i.Directory.GID != gid {
		return false
	}
	for n, a := range artifactList(i.Manifest) {
		if i.Files[n].Bytes != a.artifact.Bytes {
			return false
		}
	}
	raw, e := json.Marshal(i.Manifest.Canonical())
	if e != nil || i.Files[4].Bytes != int64(len(raw)) {
		return false
	}
	for _, v := range i.Files {
		if v.Inode == 0 || v.Bytes <= 0 || v.Mode != unix.S_IFREG|0600 || v.UID != uid || v.GID != gid || v.Links != 1 {
			return false
		}
	}
	return true
}

// ValidateOrdinaryTerminalCollectionSnapshot validates already-captured
// completed ordinary terminal collection history: the durable intent and
// receipt in their exact canonical encoding, both carrying exactly the
// caller's independently reconstructed authority and the retained
// resume_claimed ownership, and the retained publication provenance against
// the objects the intent pinned before their removal. It performs no
// filesystem access, synchronization, mutation or authorization; the caller
// must prove absence of the old published directory, of any unpublished
// stage, and of the retained runtime under held root FDs.
func ValidateOrdinaryTerminalCollectionSnapshot(intentRaw, receiptRaw, provenanceRaw []byte, authority OrdinaryTerminalCollectionAuthority, ownership Ownership, historicalGID uint32) (OrdinaryTerminalCollectionReceipt, error) {
	var in ordinaryTerminalCollectionIntent
	var r OrdinaryTerminalCollectionReceipt
	decodeCanonical := func(raw []byte, out any) bool {
		if len(raw) == 0 || len(raw) > 128<<10 {
			return false
		}
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if d.Decode(out) != nil || d.More() {
			return false
		}
		canonical, e := json.Marshal(out)
		return e == nil && bytes.Equal(raw, append(canonical, '\n'))
	}
	if !authority.Valid() || !decodeCanonical(intentRaw, &in) || !decodeCanonical(receiptRaw, &r) {
		return OrdinaryTerminalCollectionReceipt{}, ErrRecoveryRequired
	}
	owner := OwnershipSHA256(ownership)
	if !in.validWithOwner(uint32(os.Geteuid()), historicalGID) || !r.Valid() || in.Authority != authority || r.Authority != authority || !in.Manifest.Equal(r.Manifest) || owner == "" || OwnershipSHA256(in.Ownership) != owner || OwnershipSHA256(r.Ownership) != owner || authority.OwnershipSHA256 != owner {
		return OrdinaryTerminalCollectionReceipt{}, ErrRecoveryRequired
	}
	if ValidatePublicationSnapshot(provenanceRaw, r.Manifest, in.Directory, in.Files) != nil {
		return OrdinaryTerminalCollectionReceipt{}, ErrRecoveryRequired
	}
	return r, nil
}
func readOrdinaryTerminalCollectionLocked(root int, id, pin string) (OrdinaryTerminalCollectionReceipt, bool, error) {
	var r OrdinaryTerminalCollectionReceipt
	if !storeID.MatchString(id) || !storeHash.MatchString(pin) {
		return r, false, ErrInvalid
	}
	found, e := readCollectionJSON(root, id+".ordinary-collected.json", &r)
	if e != nil || !found {
		return r, found, e
	}
	if !r.Valid() || r.Manifest.CheckpointID != id || r.Manifest.SHA256() != pin {
		return OrdinaryTerminalCollectionReceipt{}, false, ErrRecoveryRequired
	}
	o, found, e := readOwnership(root, r.Manifest)
	if e != nil || !found || OwnershipSHA256(o) != OwnershipSHA256(r.Ownership) {
		return OrdinaryTerminalCollectionReceipt{}, false, ErrRecoveryRequired
	}
	var st unix.Stat_t
	if e = unix.Fstatat(root, id, &st, unix.AT_SYMLINK_NOFOLLOW); e != unix.ENOENT {
		return OrdinaryTerminalCollectionReceipt{}, false, ErrRecoveryRequired
	}
	return r, true, nil
}
func (s *Reader) ReadOrdinaryTerminalCollectionMetadata(ctx context.Context, id, pin string) (OrdinaryTerminalCollectionReceipt, bool, error) {
	var r OrdinaryTerminalCollectionReceipt
	found := false
	e := s.withLocked(ctx, func(fd int) error {
		var e error
		r, found, e = readOrdinaryTerminalCollectionLocked(fd, id, pin)
		return e
	})
	return r, found, e
}
func (s *Store) CollectOrdinaryTerminal(ctx context.Context, id, pin string, authority OrdinaryTerminalCollectionAuthority) (OrdinaryTerminalCollectionReceipt, error) {
	return s.collectOrdinaryTerminal(ctx, id, pin, authority, nil)
}

func (s *Store) collectOrdinaryTerminal(ctx context.Context, id, pin string, authority OrdinaryTerminalCollectionAuthority, hook func(string) error) (OrdinaryTerminalCollectionReceipt, error) {
	var result OrdinaryTerminalCollectionReceipt
	e := s.withOwned(ctx, func(root int) error {
		if !storeID.MatchString(id) || !storeHash.MatchString(pin) || !authority.Valid() || authority.TerminalAt.After(time.Now().UTC()) {
			return ErrInvalid
		}
		if err := requireNoExportHold(root, id); err != nil {
			return err
		}
		if e := ordinaryPublicationNames(root, id, authority); e != nil {
			return e
		}
		if e := ordinaryReceiptStagePreflight(root, id, authority); e != nil {
			return e
		}
		if r, ok, e := readOrdinaryTerminalCollectionLocked(root, id, pin); e != nil {
			return e
		} else if ok {
			if r.Authority != authority {
				return ErrConflict
			}
			for _, stage := range OrdinaryTerminalPublicationStages(id, authority) {
				var st unix.Stat_t
				if e := unix.Fstatat(root, stage, &st, unix.AT_SYMLINK_NOFOLLOW); e != unix.ENOENT {
					return ErrRecoveryRequired
				}
			}
			result = r
			return confirmCollection(root, id, syncDir(root, "ordinary-collect-replay-root"))
		}
		var in ordinaryTerminalCollectionIntent
		exists, e := readCollectionJSON(root, id+".ordinary-collection-intent.json", &in)
		if e != nil {
			return e
		}
		if !exists {
			m, e := verifyLocked(ctx, root, id, pin)
			if e != nil {
				return e
			}
			o, ok, e := readOwnership(root, m)
			if e != nil {
				return e
			}
			if !ok || !authority.ValidFor(m, o) {
				return ErrBusy
			}
			dir, e := openCheckpointDir(root, id)
			if e != nil {
				return e
			}
			defer unix.Close(dir)
			in = ordinaryTerminalCollectionIntent{Version: 1, Manifest: m, Ownership: o, Authority: authority}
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
			if e = writeOrdinaryPublication(root, id, authority, "intent", in, hook); e != nil {
				return e
			}
		} else if e = syncDir(root, "ordinary-collect-replay-root"); e != nil {
			// An intent observed on replay may not be durable yet; no payload
			// unlink may become durable before it.
			return e
		}
		if !in.valid() || in.Manifest.CheckpointID != id || in.Manifest.SHA256() != pin || in.Authority != authority {
			return ErrRecoveryRequired
		}
		o, ok, e := readOwnership(root, in.Manifest)
		if e != nil || !ok || OwnershipSHA256(o) != OwnershipSHA256(in.Ownership) {
			return ErrRecoveryRequired
		}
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
				f.Close()
				if e != nil || st != in.Files[j] {
					return ErrRecoveryRequired
				}
				if !linkedCollectionEntry(root, id, in.Directory) || !linkedCollectionEntry(dir, name, in.Files[j]) {
					return ErrRecoveryRequired
				}
				if e = namespaceOp("unlink", "ordinary-collect-payload:"+name, func() error { return unix.Unlinkat(dir, name, 0) }); e != nil {
					return e
				}
				if e = syncDir(dir, "ordinary-collect-payload:"+name); e != nil {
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
			if e = namespaceOp("rmdir", "ordinary-collect-directory", func() error { return unix.Unlinkat(root, id, unix.AT_REMOVEDIR) }); e != nil {
				return e
			}
			if e = syncDir(root, "ordinary-collect-directory"); e != nil {
				return e
			}
		}
		if e = boundary("directory-absent"); e != nil {
			return e
		}
		if err := requirePayloadAbsent(root, id); err != nil {
			return err
		}
		result = OrdinaryTerminalCollectionReceipt{Version: 1, Manifest: in.Manifest, Ownership: in.Ownership, Authority: in.Authority, CollectedAt: time.Now().UTC()}
		if !result.Valid() {
			return ErrRecoveryRequired
		}
		return confirmCollection(root, id, writeOrdinaryPublication(root, id, authority, "receipt", &result, hook))
	})
	if e != nil {
		return OrdinaryTerminalCollectionReceipt{}, e
	}
	return result, nil
}

// ordinaryTerminalOwnershipMetadata preserves the original claimed ownership
// throughout partial collection and after payload removal. It grants no restore
// readiness; the immutable collection intent fences ordinary verification.
func ordinaryTerminalOwnershipMetadata(root int, id, pin string) (Manifest, Ownership, bool, error) {
	r, found, err := readOrdinaryTerminalCollectionLocked(root, id, pin)
	if err != nil {
		return Manifest{}, Ownership{}, false, err
	}
	if found {
		return r.Manifest, r.Ownership, true, nil
	}
	var in ordinaryTerminalCollectionIntent
	found, err = readCollectionJSON(root, id+".ordinary-collection-intent.json", &in)
	if err != nil || !found {
		return Manifest{}, Ownership{}, false, err
	}
	if !in.valid() || in.Manifest.CheckpointID != id || in.Manifest.SHA256() != pin {
		return Manifest{}, Ownership{}, false, ErrRecoveryRequired
	}
	o, ok, err := readOwnership(root, in.Manifest)
	if err != nil || !ok || OwnershipSHA256(o) != OwnershipSHA256(in.Ownership) {
		return Manifest{}, Ownership{}, false, ErrRecoveryRequired
	}
	return in.Manifest, o, true, nil
}
