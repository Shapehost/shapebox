package hostruntime

// Owner-bound restore and import records (CKP-06 slice R1,
// docs/design/reboot-inventory-remaining-families.md §3.1 a). A machine
// restored from a paired snapshot (RestoreSnapshot) or imported from a
// publication (BeginPublicationRestore, SealPublicationRestore) is an
// ordinary owner of the machine class. Its restore and import markers, its
// import allocation journal and its root restore reference are owner nodes
// of the existing kinds. The owner's restore.json node carries a typed
// binding, so the control plane can match the records against the owner's
// command and its restore reference row. An older control plane refuses the
// binding as an unknown field (DecodeRecoveryGraph), and a graph without a
// restored owner is byte-identical to one before R1.

import (
	"path"
	"strings"
)

// Record names of the restore and import writers
// (persistent_snapshot_restore.go, publication_import.go,
// publication_import_allocation_linux.go).
const (
	restoreMarkerName         = "restore.json"
	restorePreparedMarkerName = "restore-prepared.json"
	importMarkerName          = "publication-import.json"
	importPreparedMarkerName  = "publication-import-prepared.json"
	importDisksMarkerName     = "publication-import-disks.json"
	importAllocationFamily    = "publication-import-allocation"
	snapshotRestoreDirectory  = "snapshot-restores"
)

// RecoveryRestoreBinding is the typed binding of a restored or imported
// owner's restore.json: the restore operation, its command digest, the
// snapshot and manifest it restored, and the digest of the restore spec the
// helper derived from the command (SnapshotRestoreSpec.SHA256). An import
// also names its publication and the import spec digest
// (PublicationRestoreSpec.SHA256).
type RecoveryRestoreBinding struct {
	OperationID      string `json:"operation_id"`
	CommandSHA256    string `json:"command_sha256"`
	SnapshotID       string `json:"snapshot_id"`
	ManifestSHA256   string `json:"manifest_sha256"`
	SpecSHA256       string `json:"spec_sha256"`
	PublicationID    string `json:"publication_id,omitempty"`
	ImportSpecSHA256 string `json:"import_spec_sha256,omitempty"`
}

func (b RecoveryRestoreBinding) valid() bool {
	if !operationPattern.MatchString(b.OperationID) || !digestPattern.MatchString(b.CommandSHA256) || !operationPattern.MatchString(b.SnapshotID) || !digestPattern.MatchString(b.ManifestSHA256) || !digestPattern.MatchString(b.SpecSHA256) {
		return false
	}
	if b.PublicationID == "" {
		return b.ImportSpecSHA256 == ""
	}
	return operationPattern.MatchString(b.PublicationID) && digestPattern.MatchString(b.ImportSpecSHA256)
}

// Import reports whether the binding is a publication import's.
func (b RecoveryRestoreBinding) Import() bool { return b.PublicationID != "" }

// SHA256 is the digest a restore binding names: the canonical encoding of
// the spec, as the helper writes it into restore.json.
func (s SnapshotRestoreSpec) SHA256() string { return snapshotHash(s) }

// SHA256 is the digest an import binding names.
func (s PublicationRestoreSpec) SHA256() string { return snapshotHash(s) }

// restoreOwnerRecord parses one owner-root restore or import record path,
// fleet/<owner>/<record> or fleet/<owner>/publication-import-allocation/<n>,
// and returns its owner and record name (the allocation's with its family).
func restoreOwnerRecord(p string) (owner, record string, ok bool) {
	parts := strings.Split(p, "/")
	if len(parts) < 3 || parts[0] != "fleet" || !operationPattern.MatchString(parts[1]) {
		return "", "", false
	}
	switch {
	case len(parts) == 3:
		switch parts[2] {
		case restoreMarkerName, restorePreparedMarkerName, importMarkerName, importPreparedMarkerName, importDisksMarkerName:
			return parts[1], parts[2], true
		}
	case len(parts) == 4 && parts[2] == importAllocationFamily:
		return parts[1], importAllocationFamily, true
	}
	return "", "", false
}

// restoreReferenceOwner parses the root restore reference
// snapshot-restores/<operation>.json.
func restoreReferenceOwner(p string) (string, bool) {
	if path.Dir(p) != snapshotRestoreDirectory {
		return "", false
	}
	id, found := strings.CutSuffix(path.Base(p), ".json")
	return id, found && operationPattern.MatchString(id)
}

// restoreNodeKind is the kind of each record of the class.
func restoreNodeKind(record string) string {
	switch record {
	case restoreMarkerName, importMarkerName:
		return "intent"
	case restorePreparedMarkerName, importPreparedMarkerName:
		return "result"
	}
	return "ownership"
}

// restoreReferenceNode reports the one owner node outside its owner's
// directory: the root restore reference of a snapshot-restored owner. It
// stays in the registered root because the snapshot's delete reads it
// (snapshotRestoreReferencesAbsent), so a storage collection of the owner,
// which selects only fleet/<owner>/, refuses (rebootCollectionSubgraph).
func restoreReferenceNode(n RecoveryGraphNode) bool {
	id, ok := restoreReferenceOwner(n.Path)
	return ok && n.Kind == "intent" && n.OwnerOperationID == id
}

// restoreNodeValid is the per-node rule: only restore.json carries a
// binding, of its own owner; every record of the class has its kind.
func restoreNodeValid(n RecoveryGraphNode) bool {
	owner, record, isRecord := restoreOwnerRecord(n.Path)
	if n.Restore != nil {
		return isRecord && record == restoreMarkerName && n.Kind == "intent" && n.OwnerOperationID == owner && n.Restore.valid() && n.Restore.OperationID == owner
	}
	if isRecord {
		return record != restoreMarkerName && n.Kind == restoreNodeKind(record) && n.OwnerOperationID == owner
	}
	if _, ok := restoreReferenceOwner(n.Path); ok {
		return restoreReferenceNode(n)
	}
	return true
}

// restoreSetsValid is the graph rule: each owner with a record of the class
// has its bound restore.json, the closed set of its writer, and a live route
// that names the binding's command and manifest. A snapshot restore has its
// root reference and no import record; an import has its import marker, pair
// seals and allocation journal and no reference.
func restoreSetsValid(nodes []RecoveryGraphNode) bool {
	type set struct {
		binding *RecoveryRestoreBinding
		records map[string]bool
	}
	sets := map[string]*set{}
	member := func(owner string) *set {
		if sets[owner] == nil {
			sets[owner] = &set{records: map[string]bool{}}
		}
		return sets[owner]
	}
	routes := map[string]*RecoveryFleetRoute{}
	for _, n := range nodes {
		if n.Route != nil && n.Path == liveRouteNodePath(n.Route.OperationID) {
			routes[n.Route.OperationID] = n.Route
		}
		if owner, record, ok := restoreOwnerRecord(n.Path); ok {
			s := member(owner)
			s.records[record] = true
			if n.Restore != nil {
				b := *n.Restore
				s.binding = &b
			}
		}
		if owner, ok := restoreReferenceOwner(n.Path); ok {
			member(owner).records[snapshotRestoreDirectory] = true
		}
	}
	for owner, s := range sets {
		route := routes[owner]
		if s.binding == nil || !s.records[restorePreparedMarkerName] || route == nil || route.Owner != owner || route.CommandSHA256 != s.binding.CommandSHA256 || route.RestoreManifestSHA256 != s.binding.ManifestSHA256 {
			return false
		}
		imported := s.records[importMarkerName] || s.records[importPreparedMarkerName] || s.records[importDisksMarkerName] || s.records[importAllocationFamily]
		if s.binding.Import() != imported {
			return false
		}
		if imported {
			if !s.records[importMarkerName] || !s.records[importDisksMarkerName] || !s.records[importAllocationFamily] || s.records[snapshotRestoreDirectory] {
				return false
			}
		} else if !s.records[snapshotRestoreDirectory] {
			return false
		}
	}
	return true
}

// RebootRestoreBindings returns the graph's restore bindings by owner. The
// graph must be valid; the control plane matches each against the owner's
// command and its restore reference row (validateRebootOwnership).
func RebootRestoreBindings(g RecoveryGraph) map[string]RecoveryRestoreBinding {
	out := map[string]RecoveryRestoreBinding{}
	for _, n := range g.Nodes {
		if n.Restore != nil {
			out[n.OwnerOperationID] = *n.Restore
		}
	}
	return out
}
