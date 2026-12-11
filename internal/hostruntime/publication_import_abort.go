package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type PublicationImportAbort struct {
	Spec             PublicationRestoreSpec `json:"spec"`
	AbortOperationID string                 `json:"abort_operation_id"`
	RequestedAt      time.Time              `json:"requested_at"`
}

func (a PublicationImportAbort) ValidFor(s PublicationRestoreSpec) bool {
	return s.Valid() && a.Spec.Valid() && snapshotHash(a.Spec) == snapshotHash(s) && operationPattern.MatchString(a.AbortOperationID) && a.AbortOperationID != s.Restore.OperationID && !a.RequestedAt.IsZero()
}
func (a PublicationImportAbort) SHA256() string {
	a.RequestedAt = a.RequestedAt.UTC()
	return snapshotHash(a)
}

type PublicationImportAbortReceipt struct {
	Version   int                    `json:"version"`
	Abort     PublicationImportAbort `json:"abort"`
	RemovedAt time.Time              `json:"removed_at"`
}

func (r PublicationImportAbortReceipt) ValidFor(a PublicationImportAbort) bool {
	return a.ValidFor(a.Spec) && r.Version == 1 && r.Abort.ValidFor(a.Spec) && r.Abort.SHA256() == a.SHA256() && !r.RemovedAt.IsZero() && !r.RemovedAt.Before(a.RequestedAt)
}

type publicationImportAbortState struct {
	Abort   PublicationImportAbort
	Receipt *PublicationImportAbortReceipt
}

func readPublicationImportAborts(workspace string) (map[string]publicationImportAbortState, error) {
	out := map[string]publicationImportAbortState{}
	dir := filepath.Join(workspace, "publication-import-aborts")
	if e := trusted(dir, true); os.IsNotExist(e) {
		return out, nil
	} else if e != nil {
		return nil, e
	}
	info, e := os.Lstat(dir)
	if e != nil || info.Mode().Perm() != 0700 {
		return nil, ErrRecoveryRequired
	}
	entries, e := os.ReadDir(dir)
	if e != nil || len(entries) > 2048 {
		return nil, ErrRecoveryRequired
	}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || len(name) < 33 || !operationPattern.MatchString(name[:32]) {
			return nil, ErrRecoveryRequired
		}
		op := name[:32]
		raw, e := readJournalFile(filepath.Join(dir, name), true)
		if e != nil {
			return nil, e
		}
		s := out[op]
		switch strings.TrimPrefix(name, op) {
		case ".closing.json":
			var a PublicationImportAbort
			if decode(raw, &a) != nil || !a.ValidFor(a.Spec) || a.Spec.Restore.OperationID != op {
				return nil, ErrRecoveryRequired
			}
			s.Abort = a
		case ".receipt.json":
			var r PublicationImportAbortReceipt
			if decode(raw, &r) != nil || !r.ValidFor(r.Abort) || r.Abort.Spec.Restore.OperationID != op {
				return nil, ErrRecoveryRequired
			}
			s.Receipt = &r
		default:
			return nil, ErrRecoveryRequired
		}
		out[op] = s
	}
	// One directory barrier for every record read above (see scanJournal).
	if e := syncDir(dir); e != nil {
		return nil, e
	}
	if len(out) > 1024 {
		return nil, ErrRecoveryRequired
	}
	ids := map[string]bool{}
	for _, s := range out {
		if !s.Abort.ValidFor(s.Abort.Spec) || ids[s.Abort.AbortOperationID] || s.Receipt != nil && !s.Receipt.ValidFor(s.Abort) {
			return nil, ErrRecoveryRequired
		}
		ids[s.Abort.AbortOperationID] = true
	}
	return out, nil
}
func (f *PersistentFleet) publicationImportFence(s PublicationRestoreSpec) error {
	states, e := readPublicationImportAborts(f.p.Workspace)
	if e != nil {
		return e
	}
	if a, ok := states[s.Restore.OperationID]; ok {
		if snapshotHash(a.Abort.Spec) != snapshotHash(s) {
			return ErrProfileConflict
		}
		return ErrRecoveryRequired
	}
	return nil
}
func publicationNeverStarted(workspace string) error {
	path := filepath.Join(workspace, "persistent")
	if e := trusted(path, true); os.IsNotExist(e) {
		return nil
	} else if e != nil {
		return e
	}
	entries, e := os.ReadDir(filepath.Join(workspace, "persistent"))
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	if len(entries) != 0 {
		return ErrProfileConflict
	}
	return nil
}
func (f *PersistentFleet) LookupPublicationRestoreAbort(ctx context.Context, a PublicationImportAbort) (PublicationImportAbortReceipt, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var z PublicationImportAbortReceipt
	if !a.ValidFor(a.Spec) {
		return z, false, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, false, e
	}
	states, e := readPublicationImportAborts(f.p.Workspace)
	if e != nil {
		return z, false, e
	}
	s, ok := states[a.Spec.Restore.OperationID]
	if !ok {
		return z, false, nil
	}
	if s.Abort.SHA256() != a.SHA256() {
		return z, false, ErrProfileConflict
	}
	if s.Receipt == nil {
		return z, false, nil
	}
	return *s.Receipt, true, nil
}
func (f *PersistentFleet) AbortPublicationRestore(ctx context.Context, a PublicationImportAbort) (PublicationImportAbortReceipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var z PublicationImportAbortReceipt
	if f.closed || !a.ValidFor(a.Spec) {
		return z, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, e
	}
	states, e := readPublicationImportAborts(f.p.Workspace)
	if e != nil {
		return z, e
	}
	old, exists := states[a.Spec.Restore.OperationID]
	if exists {
		if old.Abort.SHA256() != a.SHA256() {
			return z, ErrProfileConflict
		}
		if old.Receipt != nil {
			return *old.Receipt, nil
		}
	} else {
		if len(states) >= 1024 {
			return z, ErrBusy
		}
		for _, other := range states {
			if other.Abort.AbortOperationID == a.AbortOperationID {
				return z, ErrProfileConflict
			}
		}
	}
	entries, e := f.entries()
	if e != nil {
		return z, e
	}
	var owner *Profile
	if v, ok := entries[a.Spec.Restore.OperationID]; ok {
		spec := a.Spec.Restore
		if v.Owner != spec.OperationID || v.CommandSHA256 != spec.CommandSHA256 || v.RestoreManifestSHA256 != spec.ManifestSHA256 || v.NetworkMode != spec.NetworkMode || !sameRuntimeProfile(v.RuntimeProfile, spec.RuntimeProfile) {
			return z, ErrProfileConflict
		}
		p := f.publicationAbortProfile(v)
		owner = &p
		if e = publicationNeverStarted(owner.Workspace); e != nil {
			return z, e
		}
		imported, err := readPublicationImport(owner.Workspace)
		if err == nil && !imported.ValidFor(a.Spec) {
			return z, ErrProfileConflict
		}
		if err != nil && !os.IsNotExist(err) {
			return z, err
		}
		if os.IsNotExist(err) {
			if _, err = readRestore(owner.Workspace); !os.IsNotExist(err) {
				return z, ErrRecoveryRequired
			}
		}
	}
	dir := filepath.Join(f.p.Workspace, "publication-import-aborts")
	if e = durableNamespace("mkdir", "publication-import-aborts-dir", func() error { return os.Mkdir(dir, 0700) }); e != nil && !os.IsExist(e) {
		return z, e
	}
	if e = trusted(dir, true); e != nil {
		return z, e
	}
	if e = syncDir(f.p.Workspace); e != nil {
		return z, e
	}
	if e = snapshotWrite(dir, a.Spec.Restore.OperationID+".closing.json", a); e != nil {
		return z, e
	}
	if f.publicationImportLease != nil && f.publicationImportOwner == a.Spec.Restore.OperationID {
		if f.publicationImportCommand != a.Spec.Restore.CommandSHA256 || f.publicationImportCancel == nil {
			return z, ErrRecoveryRequired
		}
		done := f.publicationImportLease
		f.publicationImportCancel()
		f.mu.Unlock()
		waitErr := error(nil)
		select {
		case <-done:
		case <-ctx.Done():
			waitErr = ctx.Err()
		case <-time.After(30 * time.Second):
			waitErr = ErrBusy
		}
		f.mu.Lock()
		if waitErr != nil {
			return z, waitErr
		}
		if f.closed {
			return z, ErrRecoveryRequired
		}
		states, e = readPublicationImportAborts(f.p.Workspace)
		if e != nil {
			return z, e
		}
		if current := states[a.Spec.Restore.OperationID]; current.Receipt != nil {
			return *current.Receipt, nil
		}
	}
	if e = ctx.Err(); e != nil {
		return z, e
	}
	if owner != nil {
		if e = publicationNeverStarted(owner.Workspace); e != nil {
			return z, e
		}
		if e = removePublicationImportPair(ctx, *owner, a.Spec); e != nil {
			return z, e
		}
	}
	// Absent Begin has no materialized fleet directory, and the closing tombstone
	// now permanently rejects delayed Begin. Unknown directories fail entries().
	z = PublicationImportAbortReceipt{Version: 1, Abort: a, RemovedAt: time.Now().UTC()}
	if !z.ValidFor(a) {
		return PublicationImportAbortReceipt{}, ErrInvalid
	}
	if e = snapshotWrite(dir, a.Spec.Restore.OperationID+".receipt.json", z); e != nil {
		return PublicationImportAbortReceipt{}, e
	}
	f.releaseIdle()
	return z, nil
}

// Historical cleanup reconstructs only immutable ownership metadata; it does
// not instantiate a runtime manager or revalidate launch artifacts.
func (f *PersistentFleet) publicationAbortProfile(v fleetEntry) Profile {
	p := f.p
	p.Workspace = filepath.Join(f.dir, v.Owner)
	p.UID = v.RuntimeUID
	p.GID = v.RuntimeGID
	p.RuntimeProfile = cloneRuntimeProfile(v.RuntimeProfile)
	p.RuntimeProfileSHA256 = v.RuntimeProfileSHA256
	p.PersistentNetworkMode = v.NetworkMode
	return p
}
