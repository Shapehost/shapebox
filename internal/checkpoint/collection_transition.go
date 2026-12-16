package checkpoint

import (
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"time"
)

// TransitionCollectionReceipt proves bounded removal of the original checkpoint
// payload after typed v3 terminal evidence. It does not dispose failed copies or
// authorize accounting by itself; the executor/CP verify those full receipts.
type TransitionCollectionReceipt struct {
	Version     int                 `json:"version"`
	Manifest    Manifest            `json:"manifest"`
	Ownership   TransitionOwnership `json:"ownership"`
	CollectedAt time.Time           `json:"collected_at"`
}
type transitionCollectionIntent struct {
	Version   int                 `json:"version"`
	Manifest  Manifest            `json:"manifest"`
	Ownership TransitionOwnership `json:"ownership"`
	Directory collectionInode     `json:"directory"`
	Files     [5]collectionInode  `json:"files"`
}

func (r TransitionCollectionReceipt) Valid() bool {
	if r.Version != 3 || !r.Manifest.Valid() || !r.Ownership.ValidFor(r.Manifest) || r.Ownership.Phase != "transition_retired" || r.CollectedAt.IsZero() || r.CollectedAt.Location() != time.UTC || r.CollectedAt.Before(r.Manifest.CreatedAt) {
		return false
	}
	if r.Ownership.ResumeExit != nil && r.CollectedAt.Before(r.Ownership.ResumeExit.ExitedAt) {
		return false
	}
	for _, ref := range r.Ownership.PriorDisposals {
		if r.CollectedAt.Before(ref.DisposedAt) {
			return false
		}
	}
	return r.Ownership.TransitionDisposal == nil || !r.CollectedAt.Before(r.Ownership.TransitionDisposal.DisposedAt)
}
func (i transitionCollectionIntent) valid() bool {
	if i.Version != 3 || !i.Manifest.Valid() || !i.Ownership.ValidFor(i.Manifest) || i.Ownership.Phase != "transition_retired" || i.Directory.Inode == 0 {
		return false
	}
	if i.Directory.Mode != unix.S_IFDIR|0700 || i.Directory.UID != uint32(os.Geteuid()) || i.Directory.GID != uint32(os.Getegid()) {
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
		if v.Inode == 0 || v.Bytes <= 0 || v.Mode != unix.S_IFREG|0600 || v.UID != uint32(os.Geteuid()) || v.GID != uint32(os.Getegid()) || v.Links != 1 {
			return false
		}
	}
	return true
}
func readTransitionCollectionLocked(root int, id, pin string) (TransitionCollectionReceipt, bool, error) {
	var r TransitionCollectionReceipt
	if !storeID.MatchString(id) || !storeHash.MatchString(pin) {
		return r, false, ErrInvalid
	}
	found, e := readCollectionJSON(root, id+".collected.json", &r)
	if e != nil || !found {
		return r, found, e
	}
	if !r.Valid() || r.Manifest.CheckpointID != id || r.Manifest.SHA256() != pin {
		return TransitionCollectionReceipt{}, false, ErrRecoveryRequired
	}
	o, found, e := readTransitionOwner(root, r.Manifest)
	if e != nil || !found || o.SHA256() != r.Ownership.SHA256() {
		return TransitionCollectionReceipt{}, false, ErrRecoveryRequired
	}
	var st unix.Stat_t
	if e = unix.Fstatat(root, id, &st, unix.AT_SYMLINK_NOFOLLOW); e != unix.ENOENT {
		return TransitionCollectionReceipt{}, false, ErrRecoveryRequired
	}
	return r, true, nil
}
func (s *Reader) ReadTransitionCollectionMetadata(ctx context.Context, id, pin string) (TransitionCollectionReceipt, bool, error) {
	var r TransitionCollectionReceipt
	found := false
	e := s.withLocked(ctx, func(fd int) error { var e error; r, found, e = readTransitionCollectionLocked(fd, id, pin); return e })
	return r, found, e
}

// ReadTransitionPublicationMetadata is ReadPublicationMetadata for a pin that
// CollectTransition removed (CKP-114). Its <id>.collected.json is the typed v3
// receipt, which the ordinary collection readers refuse by design. It reports
// found=false only when no publication record exists (legacy, never
// backfilled). A record is accepted only when it is the canonical record for
// this pin and the pin is transition-collected: the receipt is valid, bound to
// the pin and to the retained v3 owner record, that owner is ownerSHA, and the
// payload directory is absent. Anything else refuses; this never reads an
// ordinary receipt, an intent or a payload.
func (s *Reader) ReadTransitionPublicationMetadata(ctx context.Context, id, pin, ownerSHA string) (found bool, err error) {
	err = s.withLocked(ctx, func(root int) error {
		if !storeHash.MatchString(ownerSHA) {
			return ErrInvalid
		}
		p, ok, e := readProvenance(root, id, pin)
		if e != nil || !ok {
			return e
		}
		r, collected, e := readTransitionCollectionLocked(root, id, pin)
		if e != nil {
			return e
		}
		if !collected || r.Ownership.SHA256() != ownerSHA || !r.Manifest.Equal(p.Manifest) {
			return ErrRecoveryRequired
		}
		found = true
		return nil
	})
	return
}
func (s *Store) CollectTransition(ctx context.Context, id, pin, ownerSHA string) (TransitionCollectionReceipt, error) {
	return s.collectTransition(ctx, id, pin, ownerSHA, nil)
}

func (s *Store) collectTransition(ctx context.Context, id, pin, ownerSHA string, hook func(string) error) (TransitionCollectionReceipt, error) {
	var result TransitionCollectionReceipt
	e := s.withOwned(ctx, func(root int) error {
		if !storeID.MatchString(id) || !storeHash.MatchString(pin) || !storeHash.MatchString(ownerSHA) {
			return ErrInvalid
		}
		if err := requireNoExportHold(root, id); err != nil {
			return err
		}
		if r, ok, e := readTransitionCollectionLocked(root, id, pin); e != nil {
			return e
		} else if ok {
			if r.Ownership.SHA256() != ownerSHA {
				return ErrConflict
			}
			result = r
			return confirmCollection(root, id, syncDir(root, "transition-collect-replay-root"))
		}
		var in transitionCollectionIntent
		exists, e := readCollectionJSON(root, id+".collection-intent.json", &in)
		if e != nil {
			return e
		}
		if !exists {
			m, e := verifyLocked(ctx, root, id, pin)
			if e != nil {
				return e
			}
			o, ok, e := readTransitionOwner(root, m)
			if e != nil {
				return e
			}
			if !ok || o.Phase != "transition_retired" || o.SHA256() != ownerSHA {
				return ErrBusy
			}
			dir, e := openCheckpointDir(root, id)
			if e != nil {
				return e
			}
			defer unix.Close(dir)
			in = transitionCollectionIntent{Version: 3, Manifest: m, Ownership: o}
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
		} else if e = syncDir(root, "transition-collect-replay-root"); e != nil {
			// An intent observed on replay may not be durable yet; no payload
			// unlink may become durable before it.
			return e
		}
		if !in.valid() || in.Manifest.CheckpointID != id || in.Manifest.SHA256() != pin || in.Ownership.SHA256() != ownerSHA {
			return ErrRecoveryRequired
		}
		o, ok, e := readTransitionOwner(root, in.Manifest)
		if e != nil || !ok || o.SHA256() != in.Ownership.SHA256() {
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
				if e = namespaceOp("unlink", "transition-collect-payload:"+name, func() error { return unix.Unlinkat(dir, name, 0) }); e != nil {
					return e
				}
				if e = syncDir(dir, "transition-collect-payload:"+name); e != nil {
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
			if e = namespaceOp("rmdir", "transition-collect-directory", func() error { return unix.Unlinkat(root, id, unix.AT_REMOVEDIR) }); e != nil {
				return e
			}
			if e = syncDir(root, "transition-collect-directory"); e != nil {
				return e
			}
		}
		if e = boundary("directory-absent"); e != nil {
			return e
		}
		if err := requirePayloadAbsent(root, id); err != nil {
			return err
		}
		result = TransitionCollectionReceipt{Version: 3, Manifest: in.Manifest, Ownership: in.Ownership, CollectedAt: time.Now().UTC()}
		if !result.Valid() {
			return ErrRecoveryRequired
		}
		return confirmCollection(root, id, writeCollectionJSON(root, id+".collected.json", result))
	})
	if e != nil {
		return TransitionCollectionReceipt{}, e
	}
	return result, nil
}

// ReadTransitionOwnershipMetadata preserves accounting/fencing discovery during
// partial collection or damaged payloads. It is never restore readiness proof.
func (s *Reader) ReadTransitionOwnershipMetadata(ctx context.Context, id, pin string) (Manifest, TransitionOwnership, error) {
	var m Manifest
	var o TransitionOwnership
	err := s.withLocked(ctx, func(root int) error {
		if !storeID.MatchString(id) || !storeHash.MatchString(pin) {
			return ErrInvalid
		}
		r, found, e := readTransitionCollectionLocked(root, id, pin)
		if e != nil {
			return e
		}
		if found {
			m, o = r.Manifest, r.Ownership
			return nil
		}
		var in transitionCollectionIntent
		found, e = readCollectionJSON(root, id+".collection-intent.json", &in)
		if e != nil {
			return e
		}
		if found {
			if !in.valid() || in.Manifest.CheckpointID != id || in.Manifest.SHA256() != pin {
				return ErrRecoveryRequired
			}
			actual, ok, e := readTransitionOwner(root, in.Manifest)
			if e != nil || !ok || actual.SHA256() != in.Ownership.SHA256() {
				return ErrRecoveryRequired
			}
			m, o = in.Manifest, actual
			return nil
		}
		dir, e := openCheckpointDir(root, id)
		if e != nil {
			return e
		}
		defer unix.Close(dir)
		names, e := inventory(dir, 5)
		if e != nil {
			return e
		}
		allowed := map[string]bool{}
		for _, name := range collectionNames {
			allowed[name] = true
		}
		for _, name := range names {
			if !allowed[name] {
				return ErrRecoveryRequired
			}
		}
		raw, e := readStoreFile(dir, manifestFileName, MaxManifestBytes)
		if e != nil {
			return e
		}
		m, e = DecodeManifest(raw)
		if e != nil || m.CheckpointID != id || m.SHA256() != pin {
			return ErrRecoveryRequired
		}
		o, found, e = readTransitionOwner(root, m)
		if e != nil {
			return e
		}
		if !found {
			return ErrRecoveryRequired
		}
		return ctx.Err()
	})
	return m, o, err
}
