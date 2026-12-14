package checkpoint

import (
	"context"
	"errors"
	"strings"

	"golang.org/x/sys/unix"
)

// PublicationTrace is what Publish (and RecordSourceExit) leave in the store
// for one checkpoint ID before or after a commit (CKP-105 follow-up, slice S0
// of docs/design/checkpoint-post-pause-recovery.md, residue class R2/R3).
// Every field is a plain presence fact; none authorizes anything.
//
//   - Stage: a ".checkpoint-stage-*" directory exists. Stages carry a random
//     nonce, not the checkpoint ID, so any stage counts: under the owner
//     workspace lock only this workspace's Publish creates one.
//   - Provenance: "<id>.provenance.json" exists (written durably before the
//     rename; an orphaned record fences the ID).
//   - Directory: "<id>/" exists (the rename happened).
//   - Ownership: "<id>.ownership.json" exists.
//   - Verified: Directory holds exactly the published layout and its manifest
//     verifies against its own digest.
//   - SourceExit: Verified, Ownership readable and its source exit set.
type PublicationTrace struct {
	Stage      bool `json:"stage"`
	Provenance bool `json:"provenance"`
	Directory  bool `json:"directory"`
	Ownership  bool `json:"ownership"`
	Verified   bool `json:"verified"`
	SourceExit bool `json:"source_exit"`
}

// Any reports whether the store holds any trace of a publication.
func (t PublicationTrace) Any() bool {
	return t.Stage || t.Provenance || t.Directory || t.Ownership
}

// PublicationTrace reads the trace for id without changing the store: it
// takes neither the store's file lock nor runs the orphan-temporary sweep, so
// the caller must hold the owner workspace lock, which every Store mutation
// requires (Open). An unreadable name, a non-directory "<id>" or a foreign
// object is an error, never "no trace".
func (s *Reader) PublicationTrace(ctx context.Context, id string) (PublicationTrace, error) {
	var t PublicationTrace
	if !storeID.MatchString(id) {
		return t, ErrStore
	}
	if ctx == nil {
		return t, ErrStore
	}
	select {
	case s.gate <- struct{}{}:
	case <-ctx.Done():
		return t, ctx.Err()
	}
	defer func() { <-s.gate }()
	if s.closed {
		return t, ErrStore
	}
	if e := privateDirectory(s.fd); e != nil {
		return t, e
	}
	if err := requireNoExportHold(s.fd, id); err != nil {
		return t, err
	}
	names, e := inventory(s.fd, 4096)
	if e != nil {
		return t, e
	}
	for _, name := range names {
		if strings.HasPrefix(name, ".checkpoint-stage-") {
			t.Stage = true
		}
	}
	present := func(name string, kind uint32) (bool, error) {
		var st unix.Stat_t
		e := unix.Fstatat(s.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(e, unix.ENOENT) {
			return false, nil
		}
		if e != nil {
			return false, e
		}
		if uint32(st.Mode)&unix.S_IFMT != kind {
			return false, ErrStore
		}
		return true, nil
	}
	if t.Provenance, e = present(id+".provenance.json", unix.S_IFREG); e != nil {
		return PublicationTrace{}, e
	}
	if t.Directory, e = present(id, unix.S_IFDIR); e != nil {
		return PublicationTrace{}, e
	}
	if t.Ownership, e = present(id+".ownership.json", unix.S_IFREG); e != nil {
		return PublicationTrace{}, e
	}
	if !t.Directory {
		return t, nil
	}
	dir, e := openCheckpointDir(s.fd, id)
	if e != nil {
		return PublicationTrace{}, e
	}
	raw, e := readStoreFile(dir, manifestFileName, 64<<10)
	unix.Close(dir)
	if e != nil {
		// A directory without a readable manifest is still a trace; it is
		// not a verified publication.
		return t, nil
	}
	m, e := DecodeManifest(raw)
	if e != nil || m.CheckpointID != id {
		return t, nil
	}
	if _, e = verifyLocked(ctx, s.fd, id, m.SHA256()); e != nil {
		if ctx.Err() != nil {
			return PublicationTrace{}, ctx.Err()
		}
		return t, nil
	}
	t.Verified = true
	if !t.Ownership {
		return t, nil
	}
	o, ok, e := readOwnership(s.fd, m)
	if e != nil || !ok {
		return t, nil
	}
	t.SourceExit = o.SourceExit != nil
	return t, nil
}
