package hostruntime

// Node-held artifact class (CKP-06 slice S1,
// docs/design/reboot-inventory-remaining-families.md §3.1 b). A paired
// snapshot, a snapshot export reference and a completed publication import
// abort are records of the registered root that outlive their machine. No
// process holds them and no owner selects them. The graph carries each as
// ownerless nodes with a typed binding, and registration only preserves them:
// nothing is retired, collected, released or restored. No edge reaches them.

import (
	"strings"
	"unicode"
)

// Registered-root directories of the node-held class, as their writers name
// them (persistent_snapshot_store.go, persistent_snapshot_export.go,
// publication_import_abort.go).
const (
	snapshotArtifactDirectory    = "paired-snapshots"
	snapshotExportDirectory      = "snapshot-exports"
	importAbortArtifactDirectory = "publication-import-aborts"
)

// Node kinds of the class. Each is valid only under its own directory.
const (
	recoverySnapshotKind       = "snapshot"
	recoverySnapshotExportKind = "snapshot-export"
	recoveryImportAbortKind    = "import-abort"
)

// The two closed states of a paired snapshot set.
const (
	RecoverySnapshotReady   = "ready"
	RecoverySnapshotDeleted = "deleted"
)

// RecoverySnapshotBinding is the typed binding of one paired-snapshots/<id>
// set: the snapshot's identity, the manifest digest its records bind, its
// closed state and the disk MiB its control-plane reservation charges
// (ceil((root+data)/MiB), as snapshot admission and completion compute it).
type RecoverySnapshotBinding struct {
	SnapshotID      string `json:"snapshot_id"`
	ProjectID       string `json:"project_id"`
	SourceMachineID string `json:"source_machine_id"`
	ManifestSHA256  string `json:"manifest_sha256"`
	State           string `json:"state"`
	DiskMiB         int64  `json:"disk_mib"`
}

func (b RecoverySnapshotBinding) valid() bool {
	return operationPattern.MatchString(b.SnapshotID) && rebootBindingText(b.ProjectID) && operationPattern.MatchString(b.SourceMachineID) && digestPattern.MatchString(b.ManifestSHA256) &&
		(b.State == RecoverySnapshotReady || b.State == RecoverySnapshotDeleted) && b.DiskMiB > 0 && b.DiskMiB <= 1<<40
}

// RecoverySnapshotExportBinding is the typed binding of one released export
// reference snapshot-exports/<publication>.*: the publication, the snapshot it
// read, the export command digest, the decision's outcome (verified or
// canceled) and the digest of the terminal record. That record is the release
// receipt the node reported, so ReleaseSHA256 equals the control plane's
// stored release digest.
type RecoverySnapshotExportBinding struct {
	PublicationID          string `json:"publication_id"`
	SnapshotID             string `json:"snapshot_id"`
	SnapshotManifestSHA256 string `json:"snapshot_manifest_sha256"`
	CommandSHA256          string `json:"command_sha256"`
	Outcome                string `json:"outcome"`
	ReleaseSHA256          string `json:"release_sha256"`
}

func (b RecoverySnapshotExportBinding) valid() bool {
	return operationPattern.MatchString(b.PublicationID) && operationPattern.MatchString(b.SnapshotID) && digestPattern.MatchString(b.SnapshotManifestSHA256) && digestPattern.MatchString(b.CommandSHA256) &&
		(b.Outcome == "verified" || b.Outcome == "canceled") && digestPattern.MatchString(b.ReleaseSHA256)
}

// RecoveryImportAbortBinding is the typed binding of one completed
// publication import abort publication-import-aborts/<operation>.*: the
// restore operation, the abort operation, the abort digest
// (PublicationImportAbort.SHA256) and the digest of the receipt record, which
// is the receipt the node reported.
type RecoveryImportAbortBinding struct {
	OperationID      string `json:"operation_id"`
	AbortOperationID string `json:"abort_operation_id"`
	AbortSHA256      string `json:"abort_sha256"`
	ReceiptSHA256    string `json:"receipt_sha256"`
}

func (b RecoveryImportAbortBinding) valid() bool {
	return operationPattern.MatchString(b.OperationID) && operationPattern.MatchString(b.AbortOperationID) && b.AbortOperationID != b.OperationID && digestPattern.MatchString(b.AbortSHA256) && digestPattern.MatchString(b.ReceiptSHA256)
}

// rebootBindingText is the snapshot command's text rule (snapshotText).
func rebootBindingText(v string) bool {
	return len(v) > 0 && len(v) <= 128 && strings.TrimSpace(v) == v && strings.IndexFunc(v, unicode.IsControl) < 0
}

// Members of each set, as the writers name them.
var (
	snapshotRecordMembers = []string{"intent", "ready", "delete", "deleted"}
	snapshotPairMembers   = []string{"root.ext4", "data.ext4", "seals.json"}
	exportMembers         = []string{"preparing", "prepared", "closing", "released", "canceled-before-begin", "seal"}
	importAbortMembers    = []string{"closing", "receipt"}
)

// snapshotArtifactPath parses paired-snapshots/<id>.<record>.json and
// paired-snapshots/<id>/<pair file>.
func snapshotArtifactPath(p string) (id, member string, ok bool) {
	rest, found := strings.CutPrefix(p, snapshotArtifactDirectory+"/")
	if !found || len(rest) < 33 || !operationPattern.MatchString(rest[:32]) {
		return "", "", false
	}
	id = rest[:32]
	if rest[32] == '/' {
		for _, m := range snapshotPairMembers {
			if rest[33:] == m {
				return id, m, true
			}
		}
		return "", "", false
	}
	for _, m := range snapshotRecordMembers {
		if rest[32:] == "."+m+".json" {
			return id, m, true
		}
	}
	return "", "", false
}

// recordSetPath parses <directory>/<id>.<member>.json.
func recordSetPath(p, directory string, members []string) (id, member string, ok bool) {
	rest, found := strings.CutPrefix(p, directory+"/")
	if !found || len(rest) < 33 || !operationPattern.MatchString(rest[:32]) {
		return "", "", false
	}
	for _, m := range members {
		if rest[32:] == "."+m+".json" {
			return rest[:32], m, true
		}
	}
	return "", "", false
}

func snapshotExportPath(p string) (string, string, bool) {
	return recordSetPath(p, snapshotExportDirectory, exportMembers)
}
func importAbortPath(p string) (string, string, bool) {
	return recordSetPath(p, importAbortArtifactDirectory, importAbortMembers)
}

// nodeHeldPath reports whether p lies in a node-held directory.
func nodeHeldPath(p string) bool {
	for _, d := range []string{snapshotArtifactDirectory, snapshotExportDirectory, importAbortArtifactDirectory} {
		if strings.HasPrefix(p, d+"/") {
			return true
		}
	}
	return false
}

// inventoryNodeHeldRoot reports a registered-root child the node-held
// adapter inspects (CKP-06 S1): the walk admits its names for content
// validation, as it does qualification-provenance.
func inventoryNodeHeldRoot(child string) bool {
	return child == snapshotArtifactDirectory || child == snapshotExportDirectory || child == importAbortArtifactDirectory
}

// nodeHeldKind reports whether kind is one of the class's node kinds.
func nodeHeldKind(kind string) bool {
	return kind == recoverySnapshotKind || kind == recoverySnapshotExportKind || kind == recoveryImportAbortKind
}

// nodeHeldNodeValid is the per-node rule of the class. The bindings are set
// only on a node of the class's ownerless kinds, so a graph without
// node-held records is byte-identical to one before S1. A node of another kind
// carries no binding and lies outside the class's directories. A class node is
// ownerless, root-owned 0600, of its writer's size, at a member path of its
// own directory whose identifier equals its binding's.
func nodeHeldNodeValid(n RecoveryGraphNode) bool {
	bindings := 0
	for _, set := range []bool{n.Snapshot != nil, n.SnapshotExport != nil, n.ImportAbort != nil} {
		if set {
			bindings++
		}
	}
	if !nodeHeldKind(n.Kind) {
		return bindings == 0 && !nodeHeldPath(n.Path)
	}
	if bindings != 1 || n.OwnerOperationID != "" || n.UID != 0 || n.Mode != 0600 || n.Size < 1 {
		return false
	}
	switch n.Kind {
	case recoverySnapshotKind:
		id, member, ok := snapshotArtifactPath(n.Path)
		if !ok || n.Snapshot == nil || !n.Snapshot.valid() || n.Snapshot.SnapshotID != id {
			return false
		}
		if member == "root.ext4" || member == "data.ext4" {
			return n.Size <= 1<<40
		}
	case recoverySnapshotExportKind:
		id, _, ok := snapshotExportPath(n.Path)
		if !ok || n.SnapshotExport == nil || !n.SnapshotExport.valid() || n.SnapshotExport.PublicationID != id {
			return false
		}
	case recoveryImportAbortKind:
		id, _, ok := importAbortPath(n.Path)
		if !ok || n.ImportAbort == nil || !n.ImportAbort.valid() || n.ImportAbort.OperationID != id {
			return false
		}
	}
	return n.Size <= recoveryNodeHeldRecordMaxBytes
}

// recoveryNodeHeldRecordMaxBytes bounds one record of the class: the bound
// every reader of these records applies (readJournalFile).
const recoveryNodeHeldRecordMaxBytes = 65536

// Member sets of each closed form. A snapshot delete leaves its pair
// directory with seals.json only (deleteSnapshotPair unlinks the two disks).
var (
	snapshotReadyMembers   = map[string]bool{"intent": true, "ready": true, "root.ext4": true, "data.ext4": true, "seals.json": true}
	snapshotDeletedMembers = map[string]bool{"intent": true, "ready": true, "delete": true, "deleted": true, "seals.json": true}
)

func sameMembers(have, want map[string]bool) bool {
	if len(have) != len(want) {
		return false
	}
	for m := range want {
		if !have[m] {
			return false
		}
	}
	return true
}

// nodeHeldSetsValid is the graph rule of the class: each set is one closed
// form of its writer with one binding, an export reads a snapshot set of the
// graph under the same manifest, and each terminal record's digest is the one
// its binding names.
func nodeHeldSetsValid(nodes []RecoveryGraphNode) bool {
	type set struct {
		members map[string]bool
		content map[string]string
		n       RecoveryGraphNode
	}
	snapshots, exports, aborts := map[string]*set{}, map[string]*set{}, map[string]*set{}
	add := func(sets map[string]*set, id, member string, n RecoveryGraphNode, same func(a, b RecoveryGraphNode) bool) bool {
		s := sets[id]
		if s == nil {
			s = &set{members: map[string]bool{}, content: map[string]string{}, n: n}
			sets[id] = s
		}
		if s.members[member] || !same(s.n, n) {
			return false
		}
		s.members[member] = true
		s.content[member] = n.ContentSHA256
		return true
	}
	for _, n := range nodes {
		var ok bool
		switch n.Kind {
		case recoverySnapshotKind:
			id, member, _ := snapshotArtifactPath(n.Path)
			ok = add(snapshots, id, member, n, func(a, b RecoveryGraphNode) bool { return *a.Snapshot == *b.Snapshot })
		case recoverySnapshotExportKind:
			id, member, _ := snapshotExportPath(n.Path)
			ok = add(exports, id, member, n, func(a, b RecoveryGraphNode) bool { return *a.SnapshotExport == *b.SnapshotExport })
		case recoveryImportAbortKind:
			id, member, _ := importAbortPath(n.Path)
			ok = add(aborts, id, member, n, func(a, b RecoveryGraphNode) bool { return *a.ImportAbort == *b.ImportAbort })
		default:
			ok = true
		}
		if !ok {
			return false
		}
	}
	for _, s := range snapshots {
		want := snapshotReadyMembers
		if s.n.Snapshot.State == RecoverySnapshotDeleted {
			want = snapshotDeletedMembers
		}
		if !sameMembers(s.members, want) {
			return false
		}
	}
	for _, s := range exports {
		b := *s.n.SnapshotExport
		snapshot := snapshots[b.SnapshotID]
		if snapshot == nil || snapshot.n.Snapshot.ManifestSHA256 != b.SnapshotManifestSHA256 {
			return false
		}
		if s.members["canceled-before-begin"] {
			// One atomic terminal record: a cancellation that reached the
			// helper before Begin (ReleaseSnapshotExport).
			if len(s.members) != 1 || b.Outcome != "canceled" || b.ReleaseSHA256 != s.content["canceled-before-begin"] {
				return false
			}
			continue
		}
		// Begin's preparing record, the release's closing and released
		// records, the seal Begin pinned (before prepared, so prepared needs
		// it) and nothing else.
		if !s.members["preparing"] || !s.members["closing"] || !s.members["released"] || s.members["prepared"] && !s.members["seal"] || b.ReleaseSHA256 != s.content["released"] {
			return false
		}
	}
	for _, s := range aborts {
		if !sameMembers(s.members, map[string]bool{"closing": true, "receipt": true}) || s.n.ImportAbort.ReceiptSHA256 != s.content["receipt"] {
			return false
		}
	}
	return true
}

// RebootNodeHeldBindings returns the graph's node-held bindings, one per set,
// keyed by snapshot, publication and restore operation. The graph must be
// valid; the control plane matches these against its own rows.
func RebootNodeHeldBindings(g RecoveryGraph) (map[string]RecoverySnapshotBinding, map[string]RecoverySnapshotExportBinding, map[string]RecoveryImportAbortBinding) {
	snapshots := map[string]RecoverySnapshotBinding{}
	exports := map[string]RecoverySnapshotExportBinding{}
	aborts := map[string]RecoveryImportAbortBinding{}
	for _, n := range g.Nodes {
		switch {
		case n.Snapshot != nil:
			snapshots[n.Snapshot.SnapshotID] = *n.Snapshot
		case n.SnapshotExport != nil:
			exports[n.SnapshotExport.PublicationID] = *n.SnapshotExport
		case n.ImportAbort != nil:
			aborts[n.ImportAbort.OperationID] = *n.ImportAbort
		}
	}
	return snapshots, exports, aborts
}
