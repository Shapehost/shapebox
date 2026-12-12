package hostruntime

import (
	"context"
	"os"
	"path/filepath"
	"slices"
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

// readPublicationImportAborts reads the abort journal of the network
// workspace named workspace (the fleet's readers): it pins the workspace
// without following a final symlink and reads below it (SEC-90 slice 5e). A
// missing workspace holds no abort, as the path form found.
func readPublicationImportAborts(workspace string) (map[string]publicationImportAbortState, error) {
	root, e := pinPublicationRoot(workspace)
	if os.IsNotExist(e) {
		return map[string]publicationImportAbortState{}, nil
	}
	if e != nil {
		return nil, e
	}
	defer root.Close()
	out, dir, e := readPublicationImportAbortsAt(root)
	if dir != nil {
		dir.Close()
	}
	return out, e
}

// readPublicationImportAbortsAt reads the abort journal below the pinned
// network workspace root. It returns the journal it read, which the caller
// closes, for the abort to keep; nil when it is missing.
func readPublicationImportAbortsAt(root *os.File) (map[string]publicationImportAbortState, *os.File, error) {
	dir, e := openPublicationTrustedDir(root, publicationAbortsName)
	if os.IsNotExist(e) {
		return map[string]publicationImportAbortState{}, nil, nil
	}
	if e != nil {
		return nil, nil, e
	}
	out, e := readPublicationImportAbortsIn(dir)
	if e != nil {
		dir.Close()
		return nil, nil, e
	}
	return out, dir, nil
}

// readPublicationImportAbortsIn reads the abort journal open at dir, checked
// as the path form checked it (trusted, then permission bits 0700), listed
// (at most 2048 entries) and read below the descriptor in name order.
func readPublicationImportAbortsIn(dir *os.File) (map[string]publicationImportAbortState, error) {
	out := map[string]publicationImportAbortState{}
	st, e := journalStat(dir)
	if e != nil || st.Mode&0o777 != 0o700 {
		return nil, ErrRecoveryRequired
	}
	names, e := listJournalAt(dir, 2049)
	if e != nil || len(names) > 2048 {
		return nil, ErrRecoveryRequired
	}
	slices.Sort(names)
	for _, name := range names {
		// A directory is refused by its name or as a record that is not a
		// regular file (readJournalAt), as entry.IsDir refused it.
		if len(name) < 33 || !operationPattern.MatchString(name[:32]) {
			return nil, ErrRecoveryRequired
		}
		op := name[:32]
		raw, e := readJournalAt(dir, name, true)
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
	if e := syncJournalDir(dir); e != nil {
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

// publicationImportFenceAt refuses an import whose abort the abort journal
// below the pinned network workspace holds (SEC-90 slice 5e).
func (f *PersistentFleet) publicationImportFenceAt(network *os.File, s PublicationRestoreSpec) error {
	states, dir, e := readPublicationImportAbortsAt(network)
	if dir != nil {
		dir.Close()
	}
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
	// SEC-90 slice 5e: the abort journal, the fleet directory and the owner
	// workspace are opened below one pin of the network workspace; the abort
	// writes into the journal it read and the owner it checked.
	network, e := f.pinPublicationNetworkForImport()
	if e != nil {
		return z, e
	}
	defer network.Close()
	states, dir, e := readPublicationImportAbortsAt(network)
	if e != nil {
		return z, e
	}
	defer func() {
		if dir != nil {
			dir.Close()
		}
	}()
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
	// SEC-90 slice 5f: the routes are read and the owner workspace opened
	// below the fleet directory opened beneath the same pin.
	fleet, e := f.openFleetAt(network)
	if e != nil {
		return z, e
	}
	defer fleet.Close()
	entries, e := f.entriesAt(fleet)
	if e != nil {
		return z, e
	}
	var owner *Profile
	var ws *os.File
	if v, ok := entries[a.Spec.Restore.OperationID]; ok {
		spec := a.Spec.Restore
		if v.Owner != spec.OperationID || v.CommandSHA256 != spec.CommandSHA256 || v.RestoreManifestSHA256 != spec.ManifestSHA256 || v.NetworkMode != spec.NetworkMode || !sameRuntimeProfile(v.RuntimeProfile, spec.RuntimeProfile) {
			return z, ErrProfileConflict
		}
		p := f.publicationAbortProfile(v)
		owner = &p
		// A routed owner whose workspace is missing holds no lifecycle
		// journal, no import and no pair, as the path forms found.
		if ws, e = openPublicationDir(fleet, v.Owner); os.IsNotExist(e) {
			owner, ws = nil, nil
		} else if e != nil {
			return z, e
		} else {
			defer ws.Close()
		}
	}
	if ws != nil {
		if e = publicationNeverStartedAt(ws); e != nil {
			return z, e
		}
		imported, err := readPublicationImport(ws)
		if err == nil && !imported.ValidFor(a.Spec) {
			return z, ErrProfileConflict
		}
		if err != nil && !os.IsNotExist(err) {
			return z, err
		}
		if os.IsNotExist(err) {
			if _, err = readRestoreAt(ws); !os.IsNotExist(err) {
				return z, ErrRecoveryRequired
			}
		}
	}
	held, e := ensurePublicationTrustedDir(network, publicationAbortsName, "publication-import-aborts-dir", dir)
	if e != nil {
		return z, e
	}
	dir = held
	if e = syncJournalDir(network); e != nil {
		return z, e
	}
	if e = snapshotWriteAt(dir, a.Spec.Restore.OperationID+".closing.json", a); e != nil {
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
		states, e = readPublicationImportAbortsIn(dir)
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
		if e = publicationNeverStartedAt(ws); e != nil {
			return z, e
		}
		if e = removePublicationImportPair(ctx, ws, *owner, a.Spec); e != nil {
			return z, e
		}
	}
	// Absent Begin has no materialized fleet directory, and the closing tombstone
	// now permanently rejects delayed Begin. Unknown directories fail entries().
	z = PublicationImportAbortReceipt{Version: 1, Abort: a, RemovedAt: time.Now().UTC()}
	if !z.ValidFor(a) {
		return PublicationImportAbortReceipt{}, ErrInvalid
	}
	if e = snapshotWriteAt(dir, a.Spec.Restore.OperationID+".receipt.json", z); e != nil {
		return PublicationImportAbortReceipt{}, e
	}
	f.releaseIdleAt(fleet)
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
