//go:build linux

package hostruntime

import (
	"encoding/json"
	"path"
	"sort"
	"strings"
)

// validateRootArtifacts validates the registered root's unowned record
// directories: qualification provenance (CKP-06 P1), then the node-held
// artifact class (S1).
func (s *recoveryInventorySnapshot) validateRootArtifacts(q RecoveryInventoryRequest, root RecoveryRootComponent) error {
	if e := s.validateQualificationProvenance(q, root); e != nil {
		return e
	}
	if e := s.validateNodeHeldArtifacts(q); e != nil {
		return e
	}
	// The owner-bound restore references (CKP-06 R1): their directory here,
	// each record in its owner's pass.
	return s.validateRestoreReferenceDirectory()
}

// validateNodeHeldArtifacts accepts the registered root's paired-snapshots,
// snapshot-exports and publication-import-aborts directories as the
// node-held artifact class (CKP-06 S1,
// docs/design/reboot-inventory-remaining-families.md §3.1 b).
//
// A ready paired snapshot is an immutable disk pair of a stopped source; a
// released export reference and a completed import abort are tombstones. None
// is held by a process, and each outlives its machine. The adapter reads only
// the held snapshot and accepts exactly the closed forms their writers leave:
//
//   - a snapshot set (Snapshot, publishSnapshotPair, deleteSnapshotPair):
//     ready (intent, ready, and the pair directory with both disks and
//     seals.json) or deleted (also delete and deleted, the pair directory
//     with seals.json only);
//   - an export reference (BeginSnapshotExport, ReleaseSnapshotExport):
//     released (preparing, closing, released; prepared only with its seal),
//     or the one canceled-before-begin record;
//   - an import abort (AbortPublicationRestore): closing and receipt.
//
// An unfinished form refuses with its own typed reason; any other name,
// object or record refuses as the family's record. Nothing is replayed,
// repaired, removed or restored. Each record becomes an ownerless node with
// its set's typed binding and no edge; the control plane matches the
// bindings one to one against its own rows (validateRebootOwnership).
func (s *recoveryInventorySnapshot) validateNodeHeldArtifacts(q RecoveryInventoryRequest) error {
	snapshots, e := s.validatePairedSnapshots(q)
	if e != nil {
		return e
	}
	if e = s.validateSnapshotExports(q, snapshots); e != nil {
		return e
	}
	return s.validateImportAborts()
}

// inventorySnapshotSet is one accepted paired-snapshots/<id> set.
type inventorySnapshotSet struct {
	record  snapshotRecord
	pair    snapshotPairSeal
	binding RecoverySnapshotBinding
}

// nodeHeldDirectory checks one class directory and returns its files by
// name. Every object below it must be a regular file, except the directories
// sub admits; sub may be nil.
func (s *recoveryInventorySnapshot) nodeHeldDirectory(dir, reason string, sub func(string, RecoveryRootComponent) bool) ([]string, bool, error) {
	refuse := func(name string) error { return &RecoveryInventoryRefusal{Reason: reason, Path: name} }
	directory, ok := s.dirs[dir]
	if !ok {
		return nil, false, nil
	}
	// Each writer creates its directory root-owned 0700 and refuses
	// anything else (snapshotDirectory, exportDirectory, trusted).
	if !directory.valid() || directory.UID != 0 || directory.Mode != 0700 {
		return nil, false, refuse(dir)
	}
	var names []string
	for name, d := range s.dirs {
		if strings.HasPrefix(name, dir+"/") && (sub == nil || !sub(strings.TrimPrefix(name, dir+"/"), d)) {
			names = append(names, name)
		}
	}
	for name := range s.special {
		if strings.HasPrefix(name, dir+"/") {
			names = append(names, name)
		}
	}
	if len(names) > 0 {
		sort.Strings(names)
		return nil, false, refuse(names[0])
	}
	for name := range s.files {
		if strings.HasPrefix(name, dir+"/") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names, true, nil
}

// nodeHeldRecord checks one record object and returns its bytes. An empty
// record, or one that is not complete JSON, is an exclusive write that never
// finished or that its writer emptied (writeExclusive): typed unfinished.
func (s *recoveryInventorySnapshot) nodeHeldRecord(name, reason, unfinished string) ([]byte, error) {
	f := s.files[name]
	if f == nil || f.used || f.raw == nil || f.node.UID != 0 || f.node.Mode != 0600 || f.node.Size > recoveryNodeHeldRecordMaxBytes {
		return nil, &RecoveryInventoryRefusal{Reason: reason, Path: name}
	}
	if len(f.raw) == 0 || !json.Valid(f.raw) {
		return nil, &RecoveryInventoryRefusal{Reason: unfinished, Path: name}
	}
	return f.raw, nil
}

// nodeHeldDecode decodes raw strictly and requires it to be the writer's
// exact encoding (json.Marshal of the decoded value).
func nodeHeldDecode(raw []byte, v any) bool {
	if decode(raw, v) != nil {
		return false
	}
	out, e := json.Marshal(v)
	return e == nil && string(out) == string(raw)
}

// claimNodeHeld marks a file accepted as one node of the class.
func (s *recoveryInventorySnapshot) claimNodeHeld(name, kind string, bind func(*RecoveryGraphNode)) {
	f := s.files[name]
	f.used = true
	f.node.Kind = kind
	f.node.OwnerOperationID = ""
	bind(&f.node)
}

func (s *recoveryInventorySnapshot) validatePairedSnapshots(q RecoveryInventoryRequest) (map[string]*inventorySnapshotSet, error) {
	dir := snapshotArtifactDirectory
	reason, unfinished := RecoveryRefusalSnapshotRecord, RecoveryRefusalUnfinishedSnapshot
	refuse := func(why, name string) error { return &RecoveryInventoryRefusal{Reason: why, Path: name} }
	pairs := map[string]bool{}
	// The only subdirectory is a pair directory paired-snapshots/<id>,
	// root-owned 0700 (publishSnapshotPair, snapshotOpenDir).
	names, present, e := s.nodeHeldDirectory(dir, reason, func(rest string, d RecoveryRootComponent) bool {
		if !operationPattern.MatchString(rest) || !d.valid() || d.UID != 0 || d.Mode != 0700 {
			return false
		}
		pairs[rest] = true
		return true
	})
	out := map[string]*inventorySnapshotSet{}
	if e != nil || !present {
		return out, e
	}
	members := map[string]map[string]string{}
	for _, name := range names {
		id, member, ok := snapshotArtifactPath(name)
		if !ok {
			return nil, refuse(reason, name)
		}
		if members[id] == nil {
			members[id] = map[string]string{}
		}
		members[id][member] = name
	}
	// readSnapshots reads at most 4096 entries; Snapshot refuses a new
	// identity once 512 exist.
	if len(names)+len(pairs) > 4096 || len(members) > 512 {
		return nil, refuse(reason, dir)
	}
	var ids []string
	for id := range members {
		ids = append(ids, id)
	}
	for id := range pairs {
		if members[id] == nil {
			// A pair directory without records (readSnapshots refuses).
			return nil, refuse(reason, path.Join(dir, id))
		}
	}
	starts := make(map[string]*snapshotRecord)
	sort.Strings(ids)
	for _, id := range ids {
		m := members[id]
		pairDir := path.Join(dir, id)
		intentName, ok := m["intent"]
		if !ok {
			// A ready or delete record without its capture intent.
			first := ""
			for _, name := range m {
				if first == "" || name < first {
					first = name
				}
			}
			return nil, refuse(reason, first)
		}
		raw, e := s.nodeHeldRecord(intentName, reason, unfinished)
		if e != nil {
			return nil, e
		}
		set := &inventorySnapshotSet{}
		r := &set.record
		// readSnapshots' rule, and the source is this node: the control
		// plane issued the capture to it.
		if !nodeHeldDecode(raw, r) || !r.valid() || r.Command.SnapshotID != id || r.Command.SourceNodeID != q.NodeID {
			return nil, refuse(reason, intentName)
		}
		if name, ok := m["ready"]; ok {
			ready, e := s.nodeHeldRecord(name, reason, unfinished)
			if e != nil {
				return nil, e
			}
			// The writer writes the intent's own value as the ready record.
			if string(ready) != string(raw) {
				return nil, refuse(reason, name)
			}
		}
		var deletion []byte
		for _, member := range []string{"delete", "deleted"} {
			name, ok := m[member]
			if !ok {
				continue
			}
			b, e := s.nodeHeldRecord(name, reason, unfinished)
			if e != nil {
				return nil, e
			}
			var c SnapshotCommand
			if !nodeHeldDecode(b, &c) || !c.Valid() || c.Action != "delete" || c.SnapshotID != id || c.SnapshotManifestSHA256 != r.Manifest.SHA256() || c.ProjectID != r.Command.ProjectID || !sameSnapshotSource(r.Command, c) || deletion != nil && string(deletion) != string(b) {
				return nil, refuse(reason, name)
			}
			deletion = b
		}
		_, ready := m["ready"]
		_, deleteIntent := m["delete"]
		_, deleted := m["deleted"]
		switch {
		case deleted && !deleteIntent:
			return nil, refuse(reason, m["deleted"])
		case deleteIntent && !ready:
			// Snapshot deletes only a ready snapshot.
			return nil, refuse(reason, m["delete"])
		case !ready:
			// A capture whose pair was never published ready.
			return nil, refuse(unfinished, intentName)
		case deleteIntent && !deleted:
			// A delete whose pair removal never completed.
			return nil, refuse(unfinished, m["delete"])
		}
		state := map[bool]string{false: RecoverySnapshotReady, true: RecoverySnapshotDeleted}[deleted]
		// Both states keep the pair directory and its seals.json:
		// publishSnapshotPair writes it before ready, deleteSnapshotPair
		// unlinks only the disks (snapshotDeletedPairAbsent).
		sealsName, ok := m["seals.json"]
		if !pairs[id] || !ok {
			return nil, refuse(reason, pairDir)
		}
		b, e := s.nodeHeldRecord(sealsName, reason, unfinished)
		if e != nil {
			return nil, e
		}
		p := &set.pair
		manifest := r.Manifest
		if !nodeHeldDecode(b, p) || p.ManifestSHA256 != manifest.SHA256() || p.Root.Inode == 0 || p.Data.Inode == 0 ||
			p.Root.Bytes != manifest.Root.Bytes || p.Root.SHA256 != manifest.Root.SHA256 || p.Data.Bytes != manifest.Data.Bytes || p.Data.SHA256 != manifest.Data.SHA256 {
			return nil, refuse(reason, sealsName)
		}
		for i, member := range []string{"root.ext4", "data.ext4"} {
			name, ok := m[member]
			if state == RecoverySnapshotDeleted {
				if ok {
					return nil, refuse(reason, name)
				}
				continue
			}
			if !ok {
				return nil, refuse(reason, pairDir)
			}
			want := p.Root
			if i == 1 {
				want = p.Data
			}
			// The disk is the exact object its seal names (verifySnapshotPair),
			// with the bytes the seal and manifest hash.
			f := s.files[name]
			if f.used || f.raw != nil || f.node.UID != 0 || f.node.Mode != 0600 || f.node.Size != want.Bytes || f.node.Identity != (ObjectIdentity{want.Device, want.Inode}) || f.node.ContentSHA256 != want.SHA256 {
				return nil, refuse(reason, name)
			}
		}
		set.binding = RecoverySnapshotBinding{SnapshotID: id, ProjectID: r.Command.ProjectID, SourceMachineID: r.Command.SourceMachineID, ManifestSHA256: manifest.SHA256(), State: state, DiskMiB: (manifest.Root.Bytes + manifest.Data.Bytes + (1 << 20) - 1) >> 20}
		if !set.binding.valid() {
			return nil, refuse(reason, intentName)
		}
		// Deletion removes the clones, but the manifest still describes
		// the disks of the same stopped start as any remaining ready pair.
		if prior := starts[r.Command.SourceStartOperationID]; prior != nil &&
			!sameStoppedCapture(prior.Command, r.Command, prior.Manifest.Root, prior.Manifest.Data, manifest.Root, manifest.Data) {
			return nil, refuse(reason, intentName)
		}
		starts[r.Command.SourceStartOperationID] = r
		binding := set.binding
		for _, name := range m {
			s.claimNodeHeld(name, recoverySnapshotKind, func(n *RecoveryGraphNode) { n.Snapshot = &binding })
		}
		out[id] = set
	}
	return out, nil
}

func (s *recoveryInventorySnapshot) validateSnapshotExports(q RecoveryInventoryRequest, snapshots map[string]*inventorySnapshotSet) error {
	dir := snapshotExportDirectory
	reason, unfinished := RecoveryRefusalSnapshotExportRecord, RecoveryRefusalUnfinishedPublication
	refuse := func(why, name string) error { return &RecoveryInventoryRefusal{Reason: why, Path: name} }
	// readExports refuses any subdirectory.
	names, present, e := s.nodeHeldDirectory(dir, reason, nil)
	if e != nil || !present {
		return e
	}
	members := map[string]map[string]string{}
	for _, name := range names {
		id, member, ok := snapshotExportPath(name)
		if !ok {
			return refuse(reason, name)
		}
		if members[id] == nil {
			members[id] = map[string]string{}
		}
		members[id][member] = name
	}
	// readExports' bounds: 5120 entries, 1024 references.
	if len(names) > 5120 || len(members) > 1024 {
		return refuse(reason, dir)
	}
	var ids []string
	for id := range members {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	operations := map[string]bool{}
	// status decodes one state record of publication id.
	status := func(id, member string) (ExportStatus, error) {
		var st ExportStatus
		name := members[id][member]
		raw, e := s.nodeHeldRecord(name, reason, unfinished)
		if e != nil {
			return st, e
		}
		want := member
		if member == "canceled-before-begin" {
			want = "released"
		}
		if !nodeHeldDecode(raw, &st) || !st.ValidFor(st.Command) || st.State != want || st.Command.PublicationID != id {
			return st, refuse(reason, name)
		}
		return st, nil
	}
	// source binds the command to a snapshot set of this root. begun is
	// BeginSnapshotExport's full rule for the ready snapshot it read; a
	// cancellation before Begin never read one, so only its identity binds.
	source := func(c ExportCommand, name string, begun bool) (*inventorySnapshotSet, error) {
		set := snapshots[c.SnapshotID]
		if set == nil {
			return nil, refuse(reason, name)
		}
		m := set.record.Manifest
		if set.binding.ManifestSHA256 != c.SnapshotManifestSHA256 || m.Command.ProjectID != c.ProjectID || m.Command.SourceNodeID != c.NodeID || c.NodeID != q.NodeID ||
			m.Root.Bytes != c.Source.Root.Bytes || m.Root.SHA256 != c.Source.Root.SHA256 || m.Data.Bytes != c.Source.Data.Bytes || m.Data.SHA256 != c.Source.Data.SHA256 ||
			begun && (m.Command.SourceNodeGenerationSHA256 != c.NodeGenerationSHA256 || m.Command.QualifiedProfileSHA256 != c.QualifiedProfileSHA256) {
			return nil, refuse(reason, name)
		}
		return set, nil
	}
	for _, id := range ids {
		m := members[id]
		var binding RecoverySnapshotExportBinding
		if name, ok := m["canceled-before-begin"]; ok {
			// One atomic terminal record; nothing else of this identity.
			for member, other := range m {
				if member != "canceled-before-begin" {
					return refuse(reason, other)
				}
			}
			st, e := status(id, "canceled-before-begin")
			if e != nil {
				return e
			}
			if st.Decision.Outcome != "canceled" || operations[st.Command.OperationID] {
				return refuse(reason, name)
			}
			if _, e = source(st.Command, name, false); e != nil {
				return e
			}
			operations[st.Command.OperationID] = true
			binding = RecoverySnapshotExportBinding{PublicationID: id, SnapshotID: st.Command.SnapshotID, SnapshotManifestSHA256: st.Command.SnapshotManifestSHA256, CommandSHA256: st.CommandSHA256, Outcome: "canceled", ReleaseSHA256: s.files[name].node.ContentSHA256}
		} else {
			base, ok := m["preparing"]
			if !ok {
				// A later phase without Begin's preparing record.
				first := ""
				for _, name := range m {
					if first == "" || name < first {
						first = name
					}
				}
				return refuse(reason, first)
			}
			preparing, e := status(id, "preparing")
			if e != nil {
				return e
			}
			if operations[preparing.Command.OperationID] {
				return refuse(reason, base)
			}
			operations[preparing.Command.OperationID] = true
			set, e := source(preparing.Command, base, true)
			if e != nil {
				return e
			}
			states := map[string]ExportStatus{}
			for _, member := range []string{"prepared", "closing", "released"} {
				if _, ok := m[member]; !ok {
					continue
				}
				st, e := status(id, member)
				if e != nil {
					return e
				}
				if st.CommandSHA256 != preparing.CommandSHA256 {
					return refuse(reason, m[member])
				}
				states[member] = st
			}
			if name, ok := m["seal"]; ok {
				raw, e := s.nodeHeldRecord(name, reason, unfinished)
				if e != nil {
					return e
				}
				// readExports' seal rule, and the seal pins the snapshot's own
				// pair (saveExportSeal, readExportChunk).
				var seal exportSeal
				c := preparing.Command
				if !nodeHeldDecode(raw, &seal) || seal.CommandSHA256 != preparing.CommandSHA256 || seal.Root.Inode == 0 || seal.Data.Inode == 0 ||
					seal.Root.Bytes != c.Source.Root.Bytes || seal.Root.SHA256 != c.Source.Root.SHA256 || seal.Data.Bytes != c.Source.Data.Bytes || seal.Data.SHA256 != c.Source.Data.SHA256 ||
					seal.Root != set.pair.Root || seal.Data != set.pair.Data {
					return refuse(reason, name)
				}
			} else if _, ok := m["prepared"]; ok {
				// Begin pins the seal before it writes prepared.
				return refuse(reason, m["prepared"])
			}
			released, ok := states["released"]
			if ok {
				closing, found := states["closing"]
				if !found || closing.Decision.SHA256() != released.Decision.SHA256() {
					return refuse(reason, m["released"])
				}
			}
			if !ok {
				// Begin or release never finished: the last phase present.
				last := base
				for _, member := range []string{"prepared", "closing"} {
					if name, found := m[member]; found {
						last = name
					}
				}
				return refuse(unfinished, last)
			}
			binding = RecoverySnapshotExportBinding{PublicationID: id, SnapshotID: preparing.Command.SnapshotID, SnapshotManifestSHA256: preparing.Command.SnapshotManifestSHA256, CommandSHA256: preparing.CommandSHA256, Outcome: released.Decision.Outcome, ReleaseSHA256: s.files[m["released"]].node.ContentSHA256}
		}
		if !binding.valid() {
			return refuse(reason, path.Join(dir, id))
		}
		for _, name := range m {
			s.claimNodeHeld(name, recoverySnapshotExportKind, func(n *RecoveryGraphNode) { n.SnapshotExport = &binding })
		}
	}
	return nil
}

func (s *recoveryInventorySnapshot) validateImportAborts() error {
	dir := importAbortArtifactDirectory
	reason, unfinished := RecoveryRefusalImportAbortRecord, RecoveryRefusalUnfinishedPublicationImport
	refuse := func(why, name string) error { return &RecoveryInventoryRefusal{Reason: why, Path: name} }
	// readPublicationImportAborts refuses any subdirectory.
	names, present, e := s.nodeHeldDirectory(dir, reason, nil)
	if e != nil || !present {
		return e
	}
	members := map[string]map[string]string{}
	for _, name := range names {
		id, member, ok := importAbortPath(name)
		if !ok {
			return refuse(reason, name)
		}
		if members[id] == nil {
			members[id] = map[string]string{}
		}
		members[id][member] = name
	}
	// readPublicationImportAborts' bounds: 2048 entries, 1024 aborts.
	if len(names) > 2048 || len(members) > 1024 {
		return refuse(reason, dir)
	}
	var ids []string
	for id := range members {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	aborts := map[string]bool{}
	for _, id := range ids {
		m := members[id]
		closingName, ok := m["closing"]
		if !ok {
			// A receipt without its closing tombstone.
			return refuse(reason, m["receipt"])
		}
		raw, e := s.nodeHeldRecord(closingName, reason, unfinished)
		if e != nil {
			return e
		}
		var a PublicationImportAbort
		if !nodeHeldDecode(raw, &a) || !a.ValidFor(a.Spec) || a.Spec.Restore.OperationID != id || aborts[a.AbortOperationID] {
			return refuse(reason, closingName)
		}
		aborts[a.AbortOperationID] = true
		receiptName, ok := m["receipt"]
		if !ok {
			// The pair removal never reached its receipt.
			return refuse(unfinished, closingName)
		}
		raw, e = s.nodeHeldRecord(receiptName, reason, unfinished)
		if e != nil {
			return e
		}
		var r PublicationImportAbortReceipt
		if !nodeHeldDecode(raw, &r) || !r.ValidFor(a) || r.Abort.Spec.Restore.OperationID != id {
			return refuse(reason, receiptName)
		}
		binding := RecoveryImportAbortBinding{OperationID: id, AbortOperationID: a.AbortOperationID, AbortSHA256: a.SHA256(), ReceiptSHA256: s.files[receiptName].node.ContentSHA256}
		if !binding.valid() {
			return refuse(reason, closingName)
		}
		for _, name := range m {
			s.claimNodeHeld(name, recoveryImportAbortKind, func(n *RecoveryGraphNode) { n.ImportAbort = &binding })
		}
	}
	return nil
}

// inventoryNodeHeldDirectory reports a directory the node-held adapter
// accounts for: a class directory or a pair directory under
// paired-snapshots.
func inventoryNodeHeldDirectory(name string) bool {
	switch name {
	case snapshotArtifactDirectory, snapshotExportDirectory, importAbortArtifactDirectory:
		return true
	}
	rest, ok := strings.CutPrefix(name, snapshotArtifactDirectory+"/")
	return ok && operationPattern.MatchString(rest)
}
