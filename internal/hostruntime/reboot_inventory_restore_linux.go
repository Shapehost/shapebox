//go:build linux

package hostruntime

import (
	"encoding/json"
	"sort"
	"strings"
)

// The owner-bound restore and import adapter (CKP-06 R1,
// docs/design/reboot-inventory-remaining-families.md §3.1 a).
//
// A snapshot restore (RestoreSnapshot) writes, in order: the owner's route
// with RestoreManifestSHA256, the root reference snapshot-restores/<op>.json,
// fleet/<op>/restore.json, the cloned pair, fleet/<op>/restore-prepared.json,
// then starts the owner. A publication import writes the route,
// publication-import.json (state receiving), restore.json, the allocation
// journal publication-import-allocation/<n>.{intent,retired,complete}.json
// with publication-import-disks.json before the complete record
// (allocatePublicationPair), then, once sealed, restore-prepared.json and
// publication-import-prepared.json (SealPublicationRestore). The import's
// prepared marker is redundant: the live reader treats restore-prepared.json
// alone as prepared, and StartPublicationRestore starts from it, so an import
// may have started without it.
//
// The adapter accepts exactly these records of an owner whose restore
// finished and whose prepared runtime exists, bound to the owner's route, to
// the restore spec, and for an import to the prepared disks. An unfinished
// restore refuses unfinished_restore; anything else refuses restore_record.
// Nothing is replayed, repaired or removed. A restore never writes a
// stage-shaped pool set (only a checkpoint resume does), so R1 binds no
// restore form of the tenant pool (§3.2 (ii) has no writer).

// restoreRecordMaxBytes bounds one record of the class: the bound its readers
// apply (readJournalFile).
const restoreRecordMaxBytes = 65536

// restoreRecord checks one record object and decodes it into out, which must
// be the writer's exact encoding. present is false for an absent record.
// An empty or torn record is an exclusive write that never finished
// (writeExclusive): typed unfinished.
func (s *recoveryInventorySnapshot) restoreRecord(name string, out any) (bool, error) {
	f := s.files[name]
	if f == nil {
		return false, nil
	}
	if f.used || f.raw == nil || f.node.UID != 0 || f.node.Mode != 0600 || f.node.Size > restoreRecordMaxBytes {
		return true, &RecoveryInventoryRefusal{Reason: RecoveryRefusalRestoreRecord, Path: name}
	}
	if len(f.raw) == 0 || !json.Valid(f.raw) {
		return true, &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedRestore, Path: name}
	}
	if !nodeHeldDecode(f.raw, out) {
		return true, &RecoveryInventoryRefusal{Reason: RecoveryRefusalRestoreRecord, Path: name}
	}
	return true, nil
}

// restorePins reports whether manifest was captured with the fleet's pinned
// boot artifacts, as both writers require before they write a record.
func restorePins(p Profile, m SnapshotManifest) bool {
	c := m.Command
	return c.InitrdSHA256 == profileInitrdHash(p) && c.KernelSHA256 == p.Kernel.SHA256 && c.RootFSSHA256 == p.RootFS.SHA256 && c.DataDiskSHA256 == p.DataDisk.SHA256
}

// inspectRestore validates the restore and import records of owner.
func (s *recoveryInventorySnapshot) inspectRestore(q RecoveryInventoryRequest, owner RecoveryOwnerProfile, routes map[string]RecoveryFleetRoute, prepared map[string]PersistentOwnership) error {
	id := owner.OwnerOperationID
	base := "fleet/" + id + "/"
	route := routes[id]
	ref := snapshotRestoreDirectory + "/" + id + ".json"
	refuse := func(reason, name string) error { return &RecoveryInventoryRefusal{Reason: reason, Path: name} }
	allocation := base + importAllocationFamily
	_, allocationDirectory := s.dirs[allocation]
	importNames := []string{base + importMarkerName, base + importPreparedMarkerName, base + importDisksMarkerName}
	var present []string
	for _, name := range append([]string{base + restoreMarkerName, base + restorePreparedMarkerName, ref}, importNames...) {
		if s.files[name] != nil {
			present = append(present, name)
		}
	}
	if allocationDirectory {
		present = append(present, allocation)
	}
	sort.Strings(present)
	if route.RestoreManifestSHA256 == "" {
		// An ordinary owner: no writer leaves a restore record beside it.
		if len(present) > 0 {
			return refuse(RecoveryRefusalRestoreRecord, present[0])
		}
		return nil
	}
	// A restore route. Both writers write the route first and restore.json
	// before anything that needs it, so a route alone, or with only its
	// reference or import marker, is an unfinished restore.
	var r snapshotRestoreRecord
	if ok, e := s.restoreRecord(base+restoreMarkerName, &r); e != nil {
		return e
	} else if !ok {
		for _, name := range present {
			if name != ref && name != base+importMarkerName {
				return refuse(RecoveryRefusalRestoreRecord, name)
			}
		}
		return refuse(RecoveryRefusalUnfinishedRestore, s.routePath(id))
	}
	spec := r.Spec
	if !r.valid() || spec.OperationID != id || spec.CommandSHA256 != route.CommandSHA256 || spec.ManifestSHA256 != route.RestoreManifestSHA256 || spec.NetworkMode != route.NetworkMode || !sameRuntimeProfile(spec.RuntimeProfile, route.RuntimeProfile) || !restorePins(q.FleetProfile, r.Manifest) {
		return refuse(RecoveryRefusalRestoreRecord, base+restoreMarkerName)
	}
	binding := RecoveryRestoreBinding{OperationID: id, CommandSHA256: spec.CommandSHA256, SnapshotID: spec.SnapshotID, ManifestSHA256: spec.ManifestSHA256, SpecSHA256: spec.SHA256()}
	imported := allocationDirectory
	for _, name := range importNames {
		imported = imported || s.files[name] != nil
	}
	var claims []string
	var status PublicationImportStatus
	var allocated *publicationAllocation
	if imported {
		var e error
		if status, allocated, claims, e = s.inspectImport(q, owner, r); e != nil {
			return e
		}
		binding.PublicationID = status.Spec.Source.PublicationID
		binding.ImportSpecSHA256 = status.Spec.SHA256()
		if s.files[ref] != nil {
			// An import writes no restore reference.
			return refuse(RecoveryRefusalRestoreRecord, ref)
		}
	} else {
		// RestoreSnapshot writes the reference before restore.json.
		var reference snapshotRestoreRecord
		if ok, e := s.restoreRecord(ref, &reference); e != nil {
			return e
		} else if !ok || snapshotHash(reference) != snapshotHash(r) {
			return refuse(RecoveryRefusalRestoreRecord, ref)
		}
		claims = append(claims, ref)
	}
	var done snapshotRestoreRecord
	if ok, e := s.restoreRecord(base+restorePreparedMarkerName, &done); e != nil {
		return e
	} else if !ok {
		if imported && s.files[base+importPreparedMarkerName] != nil {
			// SealPublicationRestore writes it after restore-prepared.json.
			return refuse(RecoveryRefusalRestoreRecord, base+importPreparedMarkerName)
		}
		return refuse(RecoveryRefusalUnfinishedRestore, base+restoreMarkerName)
	} else if snapshotHash(done) != snapshotHash(r) {
		return refuse(RecoveryRefusalRestoreRecord, base+restorePreparedMarkerName)
	}
	if imported {
		var sealed PublicationImportStatus
		if ok, e := s.restoreRecord(base+importPreparedMarkerName, &sealed); e != nil {
			return e
		} else if ok {
			want := status
			want.State = "prepared"
			if snapshotHash(sealed) != snapshotHash(want) {
				return refuse(RecoveryRefusalRestoreRecord, base+importPreparedMarkerName)
			}
			claims = append(claims, base+importPreparedMarkerName)
		}
	}
	// The restored owner's first runtime: its preparation opened the disks
	// the restore left (the clone, or the import's allocated pair).
	p, ok := prepared[id]
	if !ok {
		return refuse(RecoveryRefusalUnfinishedRestore, base+restorePreparedMarkerName)
	}
	if p.RootSize != r.Manifest.Root.Bytes || p.DataSize != r.Manifest.Data.Bytes {
		return refuse(RecoveryRefusalRestoreRecord, base+restorePreparedMarkerName)
	}
	// An import's complete attempt allocated the pair into the jail that
	// runtime prepared in, owned by the owner's runtime identity.
	if a := allocated; a != nil && (a.Pair.Root.Device != p.RootDisk.Device || a.Pair.Root.Inode != p.RootDisk.Inode || a.Pair.Data.Device != p.DataDisk.Device || a.Pair.Data.Inode != p.DataDisk.Inode || (ObjectIdentity{a.DirectoryDevice, a.DirectoryInode}) != p.Jail) {
		return refuse(RecoveryRefusalRestoreRecord, base+importDisksMarkerName)
	}
	claims = append(claims, base+restoreMarkerName, base+restorePreparedMarkerName)
	for _, name := range claims {
		f := s.files[name]
		f.used = true
		f.node.OwnerOperationID = id
		if owner, record, ok := restoreOwnerRecord(name); ok && owner == id {
			f.node.Kind = restoreNodeKind(record)
		} else {
			f.node.Kind = "intent" // the root restore reference
		}
	}
	b := binding
	s.files[base+restoreMarkerName].node.Restore = &b
	s.edge("command_parent", base+restoreMarkerName, s.routePath(id))
	s.edge("command_parent", base+restorePreparedMarkerName, base+restoreMarkerName)
	if !imported {
		s.edge("command_parent", ref, s.routePath(id))
	}
	return nil
}

// inspectImport validates an import's marker, allocation journal and pair
// seals against restore.json's record r. It returns the import status, the
// complete allocation attempt and the records to claim.
func (s *recoveryInventorySnapshot) inspectImport(q RecoveryInventoryRequest, owner RecoveryOwnerProfile, r snapshotRestoreRecord) (PublicationImportStatus, *publicationAllocation, []string, error) {
	var z PublicationImportStatus
	id := owner.OwnerOperationID
	base := "fleet/" + id + "/"
	refuse := func(reason, name string) error { return &RecoveryInventoryRefusal{Reason: reason, Path: name} }
	var status PublicationImportStatus
	if ok, e := s.restoreRecord(base+importMarkerName, &status); e != nil {
		return z, nil, nil, e
	} else if !ok {
		// BeginPublicationRestore writes the import marker first.
		return z, nil, nil, refuse(RecoveryRefusalRestoreRecord, base+restoreMarkerName)
	}
	spec := status.Spec
	if status.Version != 1 || status.State != "receiving" || !status.ValidFor(spec) || snapshotHash(spec.Restore) != snapshotHash(r.Spec) || snapshotHash(spec.Source.Snapshot) != snapshotHash(r.Manifest) || !restorePins(q.FleetProfile, spec.Source.Snapshot) {
		return z, nil, nil, refuse(RecoveryRefusalRestoreRecord, base+importMarkerName)
	}
	claims := []string{base + importMarkerName}
	s.edge("command_parent", base+importMarkerName, s.routePath(id))
	dir := base + importAllocationFamily
	if _, ok := s.dirs[dir]; !ok {
		if s.files[base+importDisksMarkerName] != nil {
			// Pair seals without a journal: the pre-journal import form
			// ("legacy completed imports remain readable"). R1 does not
			// accept it.
			return z, nil, nil, refuse(RecoveryRefusalSnapshotPublicationHistory, base+importDisksMarkerName)
		}
		return z, nil, nil, refuse(RecoveryRefusalUnfinishedRestore, base+restoreMarkerName)
	}
	last, records, e := s.inspectAllocation(owner, spec)
	if e != nil {
		return z, nil, nil, e
	}
	claims = append(claims, records...)
	for _, name := range records {
		s.edge("command_parent", name, base+importMarkerName)
	}
	var pair publicationPairOwnership
	if ok, e := s.restoreRecord(base+importDisksMarkerName, &pair); e != nil {
		return z, nil, nil, e
	} else if !ok || pair != last.Pair {
		// finalizePublicationAllocation writes the seals before complete.
		return z, nil, nil, refuse(RecoveryRefusalRestoreRecord, base+importDisksMarkerName)
	}
	claims = append(claims, base+importDisksMarkerName)
	s.edge("command_parent", base+importDisksMarkerName, dir+"/"+allocationName(last.Attempt, "complete"))
	return status, &last, claims, nil
}

// inspectAllocation validates the import allocation journal as
// readPublicationAllocations reads it, and requires its writer's closed
// form: attempts numbered from 1, every attempt but the last retired, the
// last complete. A retired attempt's files were removed before its record
// was written, so only the complete attempt's seals bind disks. It returns
// the complete attempt and the journal's records.
func (s *recoveryInventorySnapshot) inspectAllocation(owner RecoveryOwnerProfile, spec PublicationRestoreSpec) (publicationAllocation, []string, error) {
	var z publicationAllocation
	dir := "fleet/" + owner.OwnerOperationID + "/" + importAllocationFamily
	refuse := func(reason, name string) error { return &RecoveryInventoryRefusal{Reason: reason, Path: name} }
	// allocatePublicationPair creates it 0700 and readPublicationAllocations
	// refuses any other mode, owner, object or name.
	if d := s.dirs[dir]; !d.valid() || d.UID != 0 || d.Mode != 0700 {
		return z, nil, refuse(RecoveryRefusalRestoreRecord, dir)
	}
	var odd []string
	for name := range s.dirs {
		if strings.HasPrefix(name, dir+"/") {
			odd = append(odd, name)
		}
	}
	for name := range s.special {
		if strings.HasPrefix(name, dir+"/") {
			odd = append(odd, name)
		}
	}
	var names []string
	for name := range s.files {
		if strings.HasPrefix(name, dir+"/") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) > publicationAllocationLimit*3 {
		odd = append(odd, names[len(names)-1])
	}
	if len(odd) > 0 {
		sort.Strings(odd)
		return z, nil, refuse(RecoveryRefusalRestoreRecord, odd[0])
	}
	source := spec.Source.Snapshot
	records := map[int]map[string]publicationAllocation{}
	for _, name := range names {
		n, kind := allocationRecordName(strings.TrimPrefix(name, dir+"/"))
		if n == 0 {
			return z, nil, refuse(RecoveryRefusalRestoreRecord, name)
		}
		var r publicationAllocation
		if _, e := s.restoreRecord(name, &r); e != nil {
			return z, nil, e
		}
		if r.Version != 1 || r.Attempt != n || r.DirectoryInode == 0 || r.UID != owner.RuntimeUID || r.GID != owner.RuntimeGID || r.Pair.CommandSHA256 != spec.Restore.CommandSHA256 || r.Pair.Root.Inode == 0 || r.Pair.Data.Inode == 0 || r.Pair.Root.Inode == r.Pair.Data.Inode || r.Pair.Root.Device != r.DirectoryDevice || r.Pair.Data.Device != r.DirectoryDevice || r.Pair.Root.Bytes != source.Root.Bytes || r.Pair.Data.Bytes != source.Data.Bytes || r.Pair.Root.SHA256 != source.Root.SHA256 || r.Pair.Data.SHA256 != source.Data.SHA256 {
			return z, nil, refuse(RecoveryRefusalRestoreRecord, name)
		}
		if records[n] == nil {
			records[n] = map[string]publicationAllocation{}
		}
		records[n][kind] = r
	}
	if len(records) == 0 {
		// The directory is created before the first intent.
		return z, nil, refuse(RecoveryRefusalUnfinishedRestore, dir)
	}
	var last publicationAllocation
	for n := 1; n <= len(records); n++ {
		m := records[n]
		intent, ok := m["intent"]
		path := dir + "/" + allocationName(n, "intent")
		if !ok {
			return z, nil, refuse(RecoveryRefusalRestoreRecord, path)
		}
		retired, isRetired := m["retired"]
		complete, isComplete := m["complete"]
		if isRetired && retired != intent || isComplete && complete != intent || isRetired && isComplete {
			return z, nil, refuse(RecoveryRefusalRestoreRecord, path)
		}
		if n < len(records) && !isRetired {
			// A new attempt is only made after the last one retired.
			return z, nil, refuse(RecoveryRefusalRestoreRecord, path)
		}
		if n == len(records) && !isComplete {
			// An attempt with only its intent (the pair not yet linked or
			// sealed), or one retired with no successor.
			return z, nil, refuse(RecoveryRefusalUnfinishedRestore, path)
		}
		last = intent
	}
	return last, names, nil
}

// allocationRecordName parses an allocation record name <nn>.<kind>.json.
func allocationRecordName(name string) (int, string) {
	for n := 1; n <= publicationAllocationLimit; n++ {
		for _, kind := range []string{"intent", "retired", "complete"} {
			if name == allocationName(n, kind) {
				return n, kind
			}
		}
	}
	return 0, ""
}

// validateRestoreReferenceDirectory checks the root snapshot-restores
// directory: RestoreSnapshot creates it root-owned 0700 (trusted) and writes
// only <operation>.json records in it (snapshotRestoreReferencesAbsent
// refuses anything else, and more than 2048 entries). Each record is checked
// in its owner's pass.
func (s *recoveryInventorySnapshot) validateRestoreReferenceDirectory() error {
	dir := snapshotRestoreDirectory
	d, ok := s.dirs[dir]
	if !ok {
		return nil
	}
	refuse := func(name string) error {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalRestoreRecord, Path: name}
	}
	if !d.valid() || d.UID != 0 || d.Mode != 0700 {
		return refuse(dir)
	}
	var odd []string
	for name := range s.dirs {
		if strings.HasPrefix(name, dir+"/") {
			odd = append(odd, name)
		}
	}
	for name := range s.special {
		if strings.HasPrefix(name, dir+"/") {
			odd = append(odd, name)
		}
	}
	count := 0
	for name := range s.files {
		if !strings.HasPrefix(name, dir+"/") {
			continue
		}
		count++
		if _, ok := restoreReferenceOwner(name); !ok {
			odd = append(odd, name)
		}
	}
	if count > 2048 {
		return refuse(dir)
	}
	if len(odd) > 0 {
		sort.Strings(odd)
		return refuse(odd[0])
	}
	return nil
}

// refuseUnboundRestoreReferences refuses a root restore reference that no
// owner's pass bound: its operation is no graph owner's restore route, for
// example because its machine was deleted. It keeps the typed refusal it had
// before R1; this slice does not class it.
func (s *recoveryInventorySnapshot) refuseUnboundRestoreReferences() error {
	var unbound []string
	for name, f := range s.files {
		if strings.HasPrefix(name, snapshotRestoreDirectory+"/") && !f.used {
			unbound = append(unbound, name)
		}
	}
	if len(unbound) == 0 {
		return nil
	}
	sort.Strings(unbound)
	return &RecoveryInventoryRefusal{Reason: RecoveryRefusalSnapshotPublicationHistory, Path: unbound[0]}
}
