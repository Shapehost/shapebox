package checkpoint

import (
	"context"
	"time"

	"golang.org/x/sys/unix"
)

// RelinquishedCollectionAuthority references an independently authenticated
// release for this source fence. The caller must verify that release under
// the workspace lock. A prior relinquishment alone never authorizes deletion.
type RelinquishedCollectionAuthority struct {
	OperationID           string `json:"operation_id"`
	ReleaseCommandSHA256  string `json:"release_command_sha256"`
	SourceFenceSHA256     string `json:"source_fence_sha256"`
	RelinquishOperationID string `json:"relinquish_operation_id"`
	OwnershipSHA256       string `json:"ownership_sha256"`
	ManifestSHA256        string `json:"manifest_sha256"`
	DurableManifestSHA256 string `json:"durable_manifest_sha256"`
}

func (a RelinquishedCollectionAuthority) ValidFor(m Manifest, o Ownership) bool {
	r := o.Relinquishment
	return r != nil && o.ValidFor(m) && a.OwnershipSHA256 == OwnershipSHA256(o) &&
		a.ManifestSHA256 == r.ManifestSHA256 && a.DurableManifestSHA256 == r.DurableManifestSHA256 &&
		a.RelinquishOperationID == r.OperationID && ownerID.MatchString(a.OperationID) &&
		a.OperationID != r.OperationID && a.OperationID != m.Source.StartOperationID &&
		a.OperationID != m.Source.SuspendOperationID && a.OperationID != m.Source.DiskOwnerOperationID &&
		ownerDigest.MatchString(a.SourceFenceSHA256) && ownerDigest.MatchString(a.ReleaseCommandSHA256) &&
		a.ReleaseCommandSHA256 != r.CommandSHA256 && a.ReleaseCommandSHA256 != a.SourceFenceSHA256
}

type relinquishedCollectionIntent struct {
	collectionIntent
	Authority RelinquishedCollectionAuthority `json:"relinquished_authority"`
}

type RelinquishedCollectionReceipt struct {
	Version     int                             `json:"version"`
	Manifest    Manifest                        `json:"manifest"`
	Ownership   Ownership                       `json:"ownership"`
	Authority   RelinquishedCollectionAuthority `json:"relinquished_authority"`
	CollectedAt time.Time                       `json:"collected_at"`
}

func (r RelinquishedCollectionReceipt) Valid() bool {
	return r.Version == 4 && r.Authority.ValidFor(r.Manifest, r.Ownership) &&
		r.CollectedAt.Location() == time.UTC && !r.CollectedAt.Before(r.Manifest.CreatedAt) &&
		!r.CollectedAt.Before(r.Ownership.SourceExit.ExitedAt)
}

func (s *Store) CollectRelinquished(ctx context.Context, id string, a RelinquishedCollectionAuthority) (RelinquishedCollectionReceipt, error) {
	return s.collectRelinquished(ctx, id, a, nil)
}

// LookupRelinquishedCollection confirms an existing durable receipt without
// starting or advancing collection. An intent alone yields no receipt.
func (s *Store) LookupRelinquishedCollection(ctx context.Context, id string, a RelinquishedCollectionAuthority) (RelinquishedCollectionReceipt, bool, error) {
	r, err := s.relinquishedCollection(ctx, id, a, true, nil)
	return r, err == nil && r.Version == 4, err
}

func (s *Store) collectRelinquished(ctx context.Context, id string, a RelinquishedCollectionAuthority, hook func(string) error) (RelinquishedCollectionReceipt, error) {
	return s.relinquishedCollection(ctx, id, a, false, hook)
}

func (s *Store) relinquishedCollection(ctx context.Context, id string, a RelinquishedCollectionAuthority, lookupOnly bool, hook func(string) error) (RelinquishedCollectionReceipt, error) {
	var result RelinquishedCollectionReceipt
	err := s.withOwned(ctx, func(root int) error {
		if !storeID.MatchString(id) || !storeHash.MatchString(a.ManifestSHA256) {
			return ErrInvalid
		}
		if err := requireNoExportHold(root, id); err != nil {
			return err
		}
		for _, suffix := range []string{".ordinary-collection-intent.json", ".ordinary-collected.json"} {
			var st unix.Stat_t
			if unix.Fstatat(root, id+suffix, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
				return ErrRecoveryRequired
			}
		}
		p, ok, err := readProvenance(root, id, a.ManifestSHA256)
		if err != nil || !ok {
			return ErrRecoveryRequired
		}
		o, ok, err := readOwnership(root, p.Manifest)
		if err != nil || !ok {
			return ErrRecoveryRequired
		}
		if !a.ValidFor(p.Manifest, o) || o.SourceExit.ExitedAt.After(time.Now()) || p.Manifest.CreatedAt.After(time.Now()) {
			return ErrConflict
		}
		expected := relinquishedCollectionIntent{collectionIntent: collectionIntent{Version: 4, Manifest: p.Manifest, Ownership: o, Directory: p.Directory, Files: p.Files}, Authority: a}
		var in relinquishedCollectionIntent
		exists, err := readCollectionJSON(root, id+".collection-intent.json", &in)
		if err != nil {
			return err
		}
		if exists && (!in.Manifest.Equal(p.Manifest) || !sameCollectionOwnership(in.Ownership, o) || in.Version != 4 || in.Authority != a || in.Integrity != nil || len(in.ResumeDisposals) != 0 || in.Directory != p.Directory || in.Files != p.Files) {
			return ErrRecoveryRequired
		}
		found, err := readCollectionJSON(root, id+".collected.json", &result)
		if err != nil {
			return err
		}
		if found {
			var st unix.Stat_t
			if !exists || !result.Valid() || result.CollectedAt.After(time.Now()) || result.Authority != a || !result.Manifest.Equal(p.Manifest) || !sameCollectionOwnership(result.Ownership, o) || unix.Fstatat(root, id, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
				return ErrRecoveryRequired
			}
			return confirmCollection(root, id, syncDir(root, "collect-replay-root"))
		}
		if lookupOnly {
			return nil
		}
		if !exists {
			if _, err = verifyLocked(ctx, root, id, a.ManifestSHA256); err != nil {
				return err
			}
			if err = ctx.Err(); err != nil {
				return err
			}
			if err = writeCollectionJSON(root, id+".collection-intent.json", expected); err != nil {
				return err
			}
		} else if err = syncDir(root, "collect-replay-root"); err != nil {
			return err
		}
		if err = removeCollectionPayload(ctx, root, expected.collectionIntent, hook); err != nil {
			return err
		}
		result = RelinquishedCollectionReceipt{Version: 4, Manifest: p.Manifest, Ownership: o, Authority: a, CollectedAt: time.Now().UTC()}
		if !result.Valid() {
			return ErrRecoveryRequired
		}
		return confirmCollection(root, id, writeCollectionJSON(root, id+".collected.json", result))
	})
	if err != nil {
		return RelinquishedCollectionReceipt{}, err
	}
	return result, nil
}
