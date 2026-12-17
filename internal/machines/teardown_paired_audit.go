package machines

import (
	"strings"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Private snapshot result digests. The signed inventory carries command
// hashes, which cannot be compared directly with audit completion hashes.
type pairedAuditResults struct {
	captureID, captureHash, deleteID, deleteHash string
}

// Compare the independently reconstructed cold snapshot inventory against
// the supplied witness tip. Do not invent an ordinary assignment head for
// a paired-only installation. Warm checkpoint cleanup has a separate lineage.
func (p teardownEnrollmentPin) matchesColdPairs(tip teardownAssignmentAnchor, rows []audit.Row, e *teardownInventoryEvidence) bool {
	if e == nil || e.Paired == nil || len(e.ordinary) != 0 || len(e.Owners) == 0 || len(e.Owners) > 1024 ||
		e.qualificationNode != p.NodeID || e.qualificationChallenge != p.ChallengeID || e.QualificationReceiptSHA256 != p.ReceiptSHA256 ||
		!e.Generation.ValidQualificationGeneration() || e.Generation.SHA256() != p.GenerationSHA256 {
		return false
	}
	qualified := p.qualificationSequence(tip, rows)
	if qualified <= 0 {
		return false
	}
	machines, captures, err := auditedLifecycles(tip, rows, qualified)
	if err != nil || len(machines) != len(e.Owners) || len(captures) != len(e.snapshotResults) {
		return false
	}
	// Match the exclusions in teardownOwnerDeletion. An admission may name
	// a reviewed machine even when the actor is a user. A report from this
	// node can also reveal activity for an owner absent from the review.
	for _, r := range rows {
		if r.Action == "node.revoke" && r.TargetID == p.NodeID {
			var revoke struct {
				Previous  string `json:"previous_state"`
				Withdrawn int64  `json:"holders_withdrawn"`
			}
			// Only ordinary revocations are in scope. A leaked checkpoint hold
			// or any unrecognized detail requires a separate review.
			if !decodeAssignmentObject(r.Details, &revoke) || revoke.Previous == "" {
				return false
			}
		}
		if r.Action == "checkpoint.damage.incident" {
			var incident struct {
				Checkpoint string `json:"checkpoint_id"`
				Class      string `json:"class"`
				Node       string `json:"node_id"`
				Mode       string `json:"node_mode"`
			}
			if !decodeAssignmentObject(r.Details, &incident) || incident.Node == "" || incident.Node == p.NodeID {
				return false
			}
		}
		switch r.Action {
		case "publication.restore":
			// Restore admissions identify the machine only in details.
			var d struct {
				MachineID string `json:"machine_id"`
			}
			if r.TargetKind != "publication" || !decodeAssignmentObject(r.Details, &d) ||
				!commandID.MatchString(d.MachineID) || machines[d.MachineID] != nil {
				return false
			}
			continue
		case "machine.suspend", "machine.resume", "reboot.retire", "reboot.collect", "reboot.collect.repair",
			"publication.restore.abort", "publication.restore.failed":
		default:
			if !strings.HasPrefix(r.Action, "checkpoint.") {
				continue
			}
		}
		if r.ActorKind == "node" && r.ActorID == p.NodeID || machines[r.TargetID] != nil {
			return false
		}
		if r.Action == "checkpoint.discovery.cancel" {
			var d struct {
				MachineID string `json:"machine_id"`
				SuspendID string `json:"suspend_operation_id"`
			}
			if !decodeAssignmentObject(r.Details, &d) || machines[d.MachineID] != nil {
				return false
			}
		}
	}
	owners := make([]hostruntime.RecoveryOwnerClaim, 0, len(e.Owners))
	seen := map[string]bool{}
	for _, terminal := range e.Owners {
		o := terminal.Owner
		m := machines[o.MachineID]
		if m == nil || !m.journal || seen[o.MachineID] || terminal.GenerationSHA256 != p.GenerationSHA256 ||
			m.completion.ProjectID != o.ProjectID || m.admissions[0].OperationID != o.OwnerOperationID ||
			m.admissions[len(m.admissions)-1].OperationID != terminal.HeadOperationID ||
			assignmentReceipt(m.completion, p.NodeID) != terminal.DeleteSHA256 {
			return false
		}
		seen[o.MachineID] = true
		owners = append(owners, o)
	}
	snapshots, restores, ok := e.Paired.Index(owners)
	if !ok || len(snapshots) != len(captures) {
		return false
	}
	for id, capture := range captures {
		s, ok := snapshots[id]
		if !ok || s.Binding.SourceMachineID != capture.source.completion.TargetID || s.Binding.ProjectID != capture.source.completion.ProjectID ||
			e.snapshotResults[id] != capture.results {
			return false
		}
	}
	for _, m := range machines {
		first := m.admissions[0]
		if first.Action == "snapshot.restore" {
			if restores[first.OperationID].SnapshotID != first.TargetID {
				return false
			}
			delete(restores, first.OperationID)
		}
	}
	return len(restores) == 0
}
