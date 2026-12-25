package hostruntime

import (
	"maps"
	"slices"
)

// DeletedSnapshotRecord pins the exact journal bytes and filesystem
// object observed by the read-only verifier.
type DeletedSnapshotRecord struct {
	Path, SHA256 string
	Identity     ObjectIdentity
}

// DeletedSnapshotEvidence describes one complete local deletion. Binding is
// the same binding the reboot inventory would assign to all five records.
// Capture.SourceNodeID must still be matched to independent node authority.
// This confers no authority to remove history or to accept a machine delete.
type DeletedSnapshotEvidence struct {
	Binding    RecoverySnapshotBinding
	Records    [5]DeletedSnapshotRecord
	Capture    SnapshotCommand
	Delete     SnapshotCommand
	Root, Data SnapshotDisk
}

// Separate captures of one stopped start can have distinct snapshot IDs,
// manifest times and clone inodes. The source and disk contents must agree.
func sameStoppedCapture(a, b SnapshotCommand, rootA, dataA, rootB, dataB SnapshotDisk) bool {
	a.SnapshotID = b.SnapshotID
	return rootA == rootB && dataA == dataB && sameSnapshotSource(a, b)
}

// Inputs come from one verified, rechecked snapshot walk. A stopped
// incarnation may supply multiple captures. A local fork can itself be
// a source, but only under the same owner, project and machine.
func deletedSnapshotOwners(history []DeletedSnapshotEvidence, forks []SnapshotRestoreSpec) ([]RecoveryOwnerClaim, error) {
	if len(history) == 0 || len(forks) > 1024 {
		return nil, ErrRecoveryRequired
	}
	owners := make(map[string]RecoveryOwnerClaim)
	machines := make(map[string]string)
	add := func(id, project, machine string) bool {
		claim := RecoveryOwnerClaim{OwnerOperationID: id, ProjectID: project, MachineID: machine}
		if prior, ok := owners[id]; ok {
			return prior == claim
		}
		if len(owners) >= 1024 || machines[machine] != "" || !operationPattern.MatchString(project) || !operationPattern.MatchString(id) || !operationPattern.MatchString(machine) {
			return false
		}
		owners[id], machines[machine] = claim, id
		return true
	}
	sources := make(map[string]*DeletedSnapshotEvidence)
	starts := make(map[string]*DeletedSnapshotEvidence)
	type incarnation struct {
		machine    string
		generation int64
	}
	assignments := make(map[string]bool)
	generations := make(map[incarnation]bool)
	stops := make(map[string]string)
	reserved := make(map[string]bool)
	first := history[0].Capture
	for i := range history {
		item := &history[i]
		c := item.Capture
		if c.SourceNodeID != first.SourceNodeID || c.SourceNodeGenerationSHA256 != first.SourceNodeGenerationSHA256 ||
			c.QualifiedProfileSHA256 != first.QualifiedProfileSHA256 || !add(c.DiskOwnerOperationID, c.ProjectID, c.SourceMachineID) {
			return nil, ErrRecoveryRequired
		}
		if old := starts[c.SourceStartOperationID]; old != nil {
			if !sameStoppedCapture(old.Capture, c, old.Root, old.Data, item.Root, item.Data) {
				return nil, ErrRecoveryRequired
			}
		} else {
			// Only repeated captures of the same start can share an
			// assignment or a machine's non-canceled generation.
			key := incarnation{c.SourceMachineID, c.SourceGeneration}
			if assignments[c.SourceAssignmentID] || generations[key] {
				return nil, ErrRecoveryRequired
			}
			assignments[c.SourceAssignmentID], generations[key] = true, true
		}
		if old := stops[c.StopOperationID]; old != "" && old != c.SourceStartOperationID {
			return nil, ErrRecoveryRequired
		}
		starts[c.SourceStartOperationID] = item
		stops[c.StopOperationID] = c.SourceStartOperationID
		reserved[c.OperationID], reserved[item.Delete.OperationID], reserved[c.StopOperationID] = true, true, true
		sources[c.SnapshotID] = item
	}
	parents := make(map[string]string)
	for _, spec := range forks {
		source, ok := sources[spec.SnapshotID]
		if !ok || parents[spec.OperationID] != "" || spec.ProjectID != source.Capture.ProjectID ||
			spec.ManifestSHA256 != source.Binding.ManifestSHA256 || !add(spec.OperationID, spec.ProjectID, spec.Identity.MachineID) {
			return nil, ErrRecoveryRequired
		}
		parents[spec.OperationID] = source.Capture.DiskOwnerOperationID
	}
	for op := range starts {
		if reserved[op] {
			return nil, ErrRecoveryRequired
		}
	}
	out := make([]RecoveryOwnerClaim, 0, len(owners))
	visited := make(map[string]string)
	for _, id := range slices.Sorted(maps.Keys(owners)) {
		if reserved[id] || (starts[id] != nil && starts[id].Capture.DiskOwnerOperationID != id) {
			return nil, ErrRecoveryRequired
		}
		// Every restore must descend from a source outside its own chain.
		for ancestor := id; ancestor != ""; ancestor = parents[ancestor] {
			if visited[ancestor] == id {
				return nil, ErrRecoveryRequired
			}
			if visited[ancestor] != "" {
				break
			}
			visited[ancestor] = id
		}
		out = append(out, owners[id])
	}
	return out, nil
}
