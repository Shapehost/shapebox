package hostruntime

import (
	"context"
	"errors"
	"os"
)

// readPublicationImport reads the import's markers below the pinned owner
// workspace ws (SEC-90 slice 5e).
func readPublicationImport(ws *os.File) (PublicationImportStatus, error) {
	var s PublicationImportStatus
	raw, e := readJournalModeAt(ws, "publication-import.json", true)
	if e != nil {
		return s, e
	}
	if decode(raw, &s) != nil || !s.ValidFor(s.Spec) || s.State != "receiving" {
		return s, ErrRecoveryRequired
	}
	prepared, e := readJournalModeAt(ws, "publication-import-prepared.json", true)
	if e == nil {
		var p PublicationImportStatus
		if decode(prepared, &p) != nil || !p.ValidFor(s.Spec) || p.State != "prepared" {
			return s, ErrRecoveryRequired
		}
		return p, nil
	}
	if !os.IsNotExist(e) {
		return s, e
	}
	// The first durable prepared record seals writes even if a crash precedes
	// the redundant import receipt. It is the same record consumed by m.Start.
	raw, e = readJournalModeAt(ws, "restore-prepared.json", true)
	if e == nil {
		r := snapshotRestoreRecord{Spec: s.Spec.Restore, Manifest: s.Spec.Source.Snapshot}
		if !snapshotEqual(raw, r) {
			return s, ErrRecoveryRequired
		}
		s.State = "prepared"
		return s, nil
	}
	if !os.IsNotExist(e) {
		return s, e
	}
	return s, nil
}

// publicationImportManagerAt is the import owner's manager, its route read
// and its workspace created below the pinned fleet directory (SEC-90 slice
// 5f).
func (f *PersistentFleet) publicationImportManagerAt(fleet *os.File, s PublicationRestoreSpec) (*PersistentManager, error) {
	entries, e := f.entriesAt(fleet)
	if e != nil {
		return nil, e
	}
	v, ok := entries[s.Restore.OperationID]
	if !ok {
		return nil, ErrNotFound
	}
	if v.Owner != s.Restore.OperationID || v.CommandSHA256 != s.Restore.CommandSHA256 || v.RestoreManifestSHA256 != s.Restore.ManifestSHA256 || v.NetworkMode != s.Restore.NetworkMode || !sameRuntimeProfile(v.RuntimeProfile, s.Restore.RuntimeProfile) {
		return nil, ErrProfileConflict
	}
	return f.managerAt(fleet, v)
}
func (f *PersistentFleet) LookupPublicationRestore(ctx context.Context, s PublicationRestoreSpec) (PublicationImportStatus, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var z PublicationImportStatus
	if !s.Valid() {
		return z, false, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, false, e
	}
	// Receipt-only: do not create a manager or directories for an unknown import.
	ws, e := f.pinPublicationOwner(s.Restore.OperationID)
	if os.IsNotExist(e) {
		return z, false, nil
	}
	if e != nil {
		return z, false, e
	}
	defer ws.Close()
	raw, e := readJournalModeAt(ws, "publication-import.json", true)
	if os.IsNotExist(e) {
		return z, false, nil
	}
	if e != nil {
		return z, false, e
	}
	if decode(raw, &z) != nil || !z.ValidFor(s) {
		return PublicationImportStatus{}, false, ErrProfileConflict
	}
	z, e = readPublicationImport(ws)
	return z, e == nil, e
}
func (f *PersistentFleet) BeginPublicationRestore(ctx context.Context, s PublicationRestoreSpec) (PublicationImportStatus, error) {
	return f.beginPublicationRestore(ctx, s, nil)
}

// The optional boundary observer is per-call and used only by package tests.
func (f *PersistentFleet) beginPublicationRestore(ctx context.Context, s PublicationRestoreSpec, boundary func(string) error) (PublicationImportStatus, error) {
	observe := func(point string) error {
		if boundary != nil {
			return boundary(point)
		}
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var z PublicationImportStatus
	if f.closed || !s.Valid() || f.p.Initrd == nil || !f.p.supportsRuntimeProfile(s.Restore.RuntimeProfile) {
		return z, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, e
	}
	// SEC-90 slice 5e: the fence, the route alias, the markers and the
	// allocation are read and written below one pin of the network
	// workspace.
	network, e := f.pinPublicationNetworkForImport()
	if e != nil {
		return z, e
	}
	defer network.Close()
	if e := f.publicationImportFenceAt(network, s); e != nil {
		return z, e
	}
	if f.publicationImportLease != nil {
		return z, ErrBusy
	}
	source := s.Source.Snapshot.Command
	if source.InitrdSHA256 != profileInitrdHash(f.p) || source.KernelSHA256 != f.p.Kernel.SHA256 || source.RootFSSHA256 != f.p.RootFS.SHA256 || source.DataDiskSHA256 != f.p.DataDisk.SHA256 {
		return z, ErrProfileConflict
	}
	// SEC-90 slice 5f: the routes are read, the route alias written and the
	// owner workspace created below the fleet directory opened beneath the
	// same pin.
	fleet, e := f.openFleetAt(network)
	if e != nil {
		return z, e
	}
	defer fleet.Close()
	entries, e := f.entriesAt(fleet)
	if e != nil {
		return z, e
	}
	v, exists := entries[s.Restore.OperationID]
	if !exists {
		if len(entries) >= 1024 {
			return z, ErrBusy
		}
		if e = f.acquireRuntime(); e != nil {
			return z, e
		}
		defer f.releaseIdleAt(fleet)
		if e = f.admissionAt(fleet, entries, s.Restore.OperationID, true, s.Restore.RuntimeProfile); e != nil {
			return z, e
		}
		uid, identityErr := f.routeIdentityAt(fleet, entries, s.Restore.OperationID)
		if identityErr != nil {
			return z, identityErr
		}
		if uid >= f.limits.UIDBase+1024 {
			return z, ErrBusy
		}
		// W8 (docs/fleet-route-retention.md §3.3, §7).
		if e = f.refuseRetiredRouteReuse(entries, s.Restore.OperationID); e != nil {
			return z, e
		}
		if e = f.rootHistoryAdmission(); e != nil {
			return z, e
		}
		v = fleetEntry{Version: 1, Owner: s.Restore.OperationID, OperationID: s.Restore.OperationID, CommandSHA256: s.Restore.CommandSHA256, ProfileSHA256: profileHash(f.p), RuntimeUID: uid, RuntimeGID: f.limits.GIDBase + uid - f.limits.UIDBase, NetworkMode: s.Restore.NetworkMode, RuntimeProfile: cloneRuntimeProfile(s.Restore.RuntimeProfile), RuntimeProfileSHA256: profileRuntimeHash(s.Restore.RuntimeProfile), RestoreManifestSHA256: s.Restore.ManifestSHA256}
		if e = f.writeImportRoute(fleet, s.Restore.OperationID, v); e != nil {
			return z, e
		}
	}
	if e = observe("route-only"); e != nil {
		return z, e
	}
	m, e := f.publicationImportManagerAt(fleet, s)
	if e != nil {
		return z, e
	}
	if e = observe("workspace-noimport"); e != nil {
		return z, e
	}
	ws, e := openPublicationDir(fleet, s.Restore.OperationID)
	if e != nil {
		return z, e
	}
	defer ws.Close()
	old, e := readPublicationImport(ws)
	if e == nil {
		if !old.ValidFor(s) {
			return z, ErrProfileConflict
		}
		if old.State == "receiving" {
			if e = publicationAdmissionWriteAt(ws, "restore.json", snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}); e != nil {
				return z, e
			}
			if e = allocatePublicationPairAt(ctx, ws, m.p, s, nil); e != nil {
				return z, e
			}
		}
		return old, nil
	}
	if !os.IsNotExist(e) {
		return z, e
	}
	// Existing ordinary restore intents cannot be adopted by an import.
	if _, e = readRestoreAt(ws); !os.IsNotExist(e) {
		return z, ErrProfileConflict
	}
	z = PublicationImportStatus{Version: 1, Spec: s, CommandSHA256: s.Restore.CommandSHA256, State: "receiving"}
	if e = publicationAdmissionWriteAt(ws, "publication-import.json", z); e != nil {
		return z, e
	}
	if e = observe("import-norestore"); e != nil {
		return z, e
	}
	if e = publicationAdmissionWriteAt(ws, "restore.json", snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}); e != nil {
		return z, e
	}
	if e = observe("restore-noallocation"); e != nil {
		return z, e
	}
	if e = allocatePublicationPairAt(ctx, ws, m.p, s, nil); e != nil {
		return z, e
	}
	return z, nil
}
func (f *PersistentFleet) WritePublicationRestoreChunk(ctx context.Context, s PublicationRestoreSpec, role string, index int64, payload []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || !s.Valid() {
		return ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return e
	}
	network, e := f.pinPublicationNetworkForImport()
	if e != nil {
		return e
	}
	defer network.Close()
	if e := f.publicationImportFenceAt(network, s); e != nil {
		return e
	}
	if f.publicationImportLease != nil {
		return ErrBusy
	}
	fleet, e := f.openFleetAt(network)
	if e != nil {
		return e
	}
	defer fleet.Close()
	m, e := f.publicationImportManagerAt(fleet, s)
	if e != nil {
		return e
	}
	ws, e := openPublicationDir(fleet, s.Restore.OperationID)
	if e != nil {
		return e
	}
	defer ws.Close()
	status, e := readPublicationImport(ws)
	if e != nil {
		return e
	}
	if !status.ValidFor(s) || status.State != "receiving" {
		return ErrProfileConflict
	}
	return writePublicationChunk(ctx, ws, m.p, s, role, index, payload)
}
func (f *PersistentFleet) SealPublicationRestore(ctx context.Context, s PublicationRestoreSpec) (PublicationImportStatus, error) {
	return f.sealPublicationRestore(ctx, s, publicationAdmissionWriteAt)
}

// The writer injection is per-call for package crash tests. Production always
// uses atomic publication; no externally supplied fault configuration is read.
// The records are published below the pinned owner workspace the seal read.
func (f *PersistentFleet) sealPublicationRestore(ctx context.Context, s PublicationRestoreSpec, publish func(*os.File, string, any) error) (PublicationImportStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var z PublicationImportStatus
	if f.closed || !s.Valid() {
		return z, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, e
	}
	network, e := f.pinPublicationNetworkForImport()
	if e != nil {
		return z, e
	}
	defer network.Close()
	if e := f.publicationImportFenceAt(network, s); e != nil {
		return z, e
	}
	if f.publicationImportLease != nil {
		return z, ErrBusy
	}
	fleet, e := f.openFleetAt(network)
	if e != nil {
		return z, e
	}
	defer fleet.Close()
	m, e := f.publicationImportManagerAt(fleet, s)
	if e != nil {
		return z, e
	}
	ws, e := openPublicationDir(fleet, s.Restore.OperationID)
	if e != nil {
		return z, e
	}
	defer ws.Close()
	status, e := readPublicationImport(ws)
	if e != nil {
		return z, e
	}
	if !status.ValidFor(s) {
		return z, ErrProfileConflict
	}
	if status.State == "prepared" {
		return status, nil
	}
	done := make(chan struct{})
	f.publicationImportLease = done
	workCtx, cancel := context.WithCancel(ctx)
	f.publicationImportOwner = s.Restore.OperationID
	f.publicationImportCommand = s.Restore.CommandSHA256
	f.publicationImportCancel = cancel
	stop := func() bool { return false }
	if f.ctx != nil {
		stop = context.AfterFunc(f.ctx, cancel)
	}
	f.mu.Unlock()
	e = sealPublicationPair(workCtx, ws, m.p, s)
	cancel()
	stop()
	f.mu.Lock()
	f.publicationImportLease = nil
	f.publicationImportOwner = ""
	f.publicationImportCommand = ""
	f.publicationImportCancel = nil
	close(done)
	if e != nil {
		return z, e
	}
	if f.closed {
		return z, ErrRecoveryRequired
	}
	if e = ctx.Err(); e != nil {
		return z, e
	}
	if e = f.publicationImportFenceAt(network, s); e != nil {
		return z, e
	}
	r := snapshotRestoreRecord{Spec: s.Restore, Manifest: s.Source.Snapshot}
	if e = publish(ws, "restore-prepared.json", r); e != nil {
		return z, e
	}
	status.State = "prepared"
	if e = publish(ws, "publication-import-prepared.json", status); e != nil {
		return z, e
	}
	return status, nil
}
func (f *PersistentFleet) StartPublicationRestore(ctx context.Context, s PublicationRestoreSpec) (PersistentStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var z PersistentStatus
	if f.closed || !s.Valid() {
		return z, ErrInvalid
	}
	if e := ctx.Err(); e != nil {
		return z, e
	}
	network, e := f.pinPublicationNetworkForImport()
	if e != nil {
		return z, e
	}
	e = f.publicationImportFenceAt(network, s)
	if e != nil {
		network.Close()
		return z, e
	}
	if f.publicationImportLease != nil {
		network.Close()
		return z, ErrBusy
	}
	// SEC-90 slice 5f: the owner's route and the routes the admission
	// counts are read below one fleet directory, opened beneath the pin.
	fleet, e := f.openFleetAt(network)
	network.Close()
	if e != nil {
		return z, e
	}
	defer fleet.Close()
	m, e := f.publicationImportManagerAt(fleet, s)
	if e != nil {
		return z, e
	}
	ws, e := openPublicationDir(fleet, s.Restore.OperationID)
	if e != nil {
		return z, e
	}
	status, e := readPublicationImport(ws)
	ws.Close()
	if e != nil {
		return z, e
	}
	if !status.ValidFor(s) || status.State != "prepared" {
		return z, ErrRecoveryRequired
	}
	if existing, e := m.Inspect(ctx, s.Restore.OperationID); e == nil {
		return existing, nil
	} else if !errors.Is(e, ErrNotFound) {
		return z, e
	}
	if e = f.acquireRuntime(); e != nil {
		return z, e
	}
	defer f.releaseIdleAt(fleet)
	entries, e := f.entriesAt(fleet)
	if e != nil {
		return z, e
	}
	if e = f.admissionAt(fleet, entries, s.Restore.OperationID, false, s.Restore.RuntimeProfile); e != nil {
		return z, e
	}
	return m.Start(ctx, s.Restore.OperationID, s.Restore.CommandSHA256)
}

// writeImportRoute publishes the import's route record id below the pinned
// fleet directory (SEC-90 slice 5e): atomically, and idempotently for the
// same record, as the admission records are.
func (f *PersistentFleet) writeImportRoute(fleet *os.File, id string, v fleetEntry) error {
	return publicationAdmissionWriteAt(fleet, id+".json", v)
}
