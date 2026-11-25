package checkpoint

import (
	"context"
	"golang.org/x/sys/unix"
)

// ReadOwnershipMetadata reads protected canonical metadata for conservative
// reservation accounting and recovery discovery. It does NOT open, hash, or
// establish availability of artifact payloads. A successful result is never
// restore authority or readiness evidence: Verify/ClaimResume still verify all
// artifact bytes. Missing/corrupt payloads do not erase a durable resume claim.
func (s *Reader) ReadOwnershipMetadata(ctx context.Context, id, pin string) (Manifest, Ownership, error) {
	var manifest Manifest
	var ownership Ownership
	err := s.withLocked(ctx, func(root int) error {
		if !storeID.MatchString(id) || !storeHash.MatchString(pin) {
			return ErrStore
		}
		if m, o, found, e := collectionOwnershipMetadata(root, id, pin); e != nil {
			return e
		} else if found {
			manifest, ownership = m, o
			return nil
		}
		dir, err := openCheckpointDir(root, id)
		if err != nil {
			return err
		}
		defer unix.Close(dir)
		names, err := inventory(dir, 5)
		if err != nil {
			return err
		}
		allowed := map[string]bool{RootFileName: true, DataFileName: true, MemoryFileName: true, StateFileName: true, manifestFileName: true}
		for _, name := range names {
			if !allowed[name] {
				return ErrStore
			}
		}
		raw, err := readStoreFile(dir, manifestFileName, MaxManifestBytes)
		if err != nil {
			return err
		}
		m, err := DecodeManifest(raw)
		if err != nil || m.CheckpointID != id || m.SHA256() != pin {
			return ErrStore
		}
		o, exists, err := readOwnership(root, m)
		if err != nil {
			return err
		}
		if !exists {
			o = Ownership{Version: 1, CheckpointID: id, ManifestSHA256: pin, Phase: "committed"}
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		manifest, ownership = m, o
		return nil
	})
	return manifest, ownership, err
}
