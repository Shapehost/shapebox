package checkpoint

import (
	"context"

	"golang.org/x/sys/unix"
)

// ExportHold identifies one local staging operation. It grants no read,
// upload or launch authority. The caller must separately authenticate each
// operation and fence late requests after cancellation.
type ExportHold struct {
	CheckpointID   string `json:"checkpoint_id"`
	ManifestSHA256 string `json:"manifest_sha256"`
	OperationID    string `json:"operation_id"`
	CommandSHA256  string `json:"command_sha256"`
}

type exportRecord struct {
	Version          int        `json:"version"`
	Hold             ExportHold `json:"hold"`
	ProvenanceSHA256 string     `json:"provenance_sha256"`
}

func exportName(id string) string { return id + ".export-hold.json" }

// Even an unreadable or substituted record blocks consumption and deletion.
// Keep the reference beside provenance so the five sealed payload entries
// remain unchanged for damage diagnosis and reservation discovery.
func requireNoExportHold(root int, id string) error {
	if !storeID.MatchString(id) {
		return ErrInvalid
	}
	var st unix.Stat_t
	switch unix.Fstatat(root, exportName(id), &st, unix.AT_SYMLINK_NOFOLLOW) {
	case unix.ENOENT:
		return nil
	case nil:
		return ErrBusy
	default:
		return ErrRecoveryRequired
	}
}

// BeginExportHold verifies the sealed source after exit. An exact retry
// repeats verification and the durability barrier.
func (s *Store) BeginExportHold(ctx context.Context, h ExportHold) error {
	return s.changeExportHold(ctx, h, true)
}

// ReleaseExportHold confirms local absence only. An absent hold is safe
// to retry after an interrupted release, never proof that upload succeeded.
func (s *Store) ReleaseExportHold(ctx context.Context, h ExportHold) error {
	return s.changeExportHold(ctx, h, false)
}

func (s *Store) changeExportHold(ctx context.Context, h ExportHold, begin bool) error {
	id, pin := h.CheckpointID, h.ManifestSHA256
	if !storeID.MatchString(id) || !storeHash.MatchString(pin) || !storeID.MatchString(h.OperationID) || !storeHash.MatchString(h.CommandSHA256) {
		return ErrInvalid
	}
	return s.withOwned(ctx, func(root int) error {
		p, ok, err := readProvenance(root, id, pin)
		if err != nil {
			return err
		}
		if !ok {
			return ErrRecoveryRequired
		}
		name := exportName(id)
		want := exportRecord{1, h, provenanceHash(p)}
		var got exportRecord
		present, err := readCollectionJSON(root, name, &got)
		if err != nil {
			return err
		}
		if present && got != want {
			return ErrConflict
		}
		owner, ok, err := readOwnership(root, p.Manifest)
		if err != nil {
			return err
		}
		if !ok || owner.Version != 1 || owner.Phase != "source_exited" || owner.Resume != nil {
			return ErrConflict
		}
		if err = ctx.Err(); err != nil {
			return err
		}
		if begin {
			if err := requireNoCollection(root, id); err != nil {
				return err
			}
			if _, err = verifyPayloadLocked(ctx, root, id, pin); err != nil {
				return err
			}
			if !present {
				return writeCollectionJSON(root, name, want)
			}
		} else if present {
			// A transfer can detect damaged bytes. Release the matching hold without
			// treating damaged bytes as verified or modifying any of the artifacts.
			dir, err := openCheckpointDir(root, id)
			if err != nil {
				return err
			}
			defer unix.Close(dir)
			if st, err := collectionStat(dir); err != nil || !samePublicationDirectory(st, p.Directory) {
				return ErrRecoveryRequired
			}
			if err = namespaceOp("unlink", "export-release", func() error { return unix.Unlinkat(root, name, 0) }); err != nil {
				return err
			}
			boundaryFault("export-unlinked")
		}
		return syncDir(root, "export-root")
	})
}

func requireNoCollection(root int, id string) error {
	if !storeID.MatchString(id) {
		return ErrInvalid
	}
	// An interrupted collection may still have all five objects.
	for _, suffix := range []string{".collection-intent.json", ".collected.json"} {
		var st unix.Stat_t
		if unix.Fstatat(root, id+suffix, &st, unix.AT_SYMLINK_NOFOLLOW) != unix.ENOENT {
			return ErrRecoveryRequired
		}
	}
	return nil
}
