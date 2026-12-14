package hostruntime

import "strings"

// Teardown uses the same canonical graph as recovery. Check the records at
// registration even when the caller supplied the graph without an inspection.
// Warm stop records are never valid for registration.
// A delete on an unrelated owner does not disqualify an ordinary restore.
func (g RecoveryGraph) hasTeardownOnlyHistory() bool {
	restores := make(map[string]bool)
	for _, n := range g.Nodes {
		owner := n.OwnerOperationID
		if n.Restore != nil && !n.Restore.Import() {
			restores["fleet/"+owner] = true
		}
		if (strings.HasSuffix(n.Path, ".checkpoint-stop-intent.json") || strings.HasSuffix(n.Path, ".checkpoint-stopped.json")) &&
			strings.HasPrefix(n.Path, "fleet/") && strings.Contains(n.Path, "/"+checkpointJournalName+"/") {
			return true
		}
	}
	for _, n := range g.Nodes {
		// A restart names the receipt after its head in the original
		// restore owner's deletion directory.
		dir, _, deletion := strings.Cut(n.Path, "/"+persistentDeletionFamily+"/")
		if deletion && restores[dir] && strings.HasSuffix(n.Path, ".receipt.json") {
			return true
		}
	}
	return false
}
