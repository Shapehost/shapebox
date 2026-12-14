//go:build linux

package nodeteardown

import (
	"encoding/json"
	"errors"
	"path/filepath"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The checkpoint reader proves the complete cleanup, including every store
// collection. Bind its exact intent and completion to a second descriptor-
// relative observation before counting the owner as deleted alongside
// paired snapshots. The inventory path always requires its graph.
type checkpointDeleteEvidence struct {
	owner, intent, completion string
}

func (p *planner) pairedOwnerReceipts(ws string, owners []string) ([]checkpointDeleteEvidence, bool) {
	var proofs []checkpointDeleteEvidence
	var ordinary []string
	for _, owner := range owners {
		if operationName.MatchString(owner) {
			if proof, ok := p.checkpointDeleteReceipt(ws, owner); ok {
				proofs = append(proofs, proof)
				continue
			}
		}
		ordinary = append(ordinary, owner)
	}
	_, _, ok := p.ownersRetained(ws, ordinary)
	return proofs, ok
}

func (p *planner) checkpointDeleteReceipt(ws, owner string) (checkpointDeleteEvidence, bool) {
	read := func(name string) ([]byte, bool) {
		return p.rootRecord(ws+"/"+hostruntime.RebootCheckpointDeletedOwnerRecordPath(owner, name), 512<<10, 0600)
	}
	raw, ok := read("completed.json")
	var result hostruntime.CheckpointCleanupResult
	if !ok || json.Unmarshal(raw, &result) != nil || result.Command.DiskOwnerOperationID != owner || !result.ValidFor(result.Command) {
		return checkpointDeleteEvidence{}, false
	}
	intent, ok := read("intent.json")
	if !ok || sum(intent) != result.Command.SHA256() {
		return checkpointDeleteEvidence{}, false
	}
	return checkpointDeleteEvidence{owner, sum(intent), sum(raw)}, true
}

func checkpointDeletesMatch(proofs []checkpointDeleteEvidence, g hostruntime.RecoveryGraph) bool {
	if len(proofs) == 0 {
		return true
	}
	type record struct{ owner, kind, digest string }
	want := make(map[string]record, 2*len(proofs))
	for _, proof := range proofs {
		want[hostruntime.RebootCheckpointDeletedOwnerRecordPath(proof.owner, "intent.json")] = record{proof.owner, "intent", proof.intent}
		want[hostruntime.RebootCheckpointDeletedOwnerRecordPath(proof.owner, "completed.json")] = record{proof.owner, "result", proof.completion}
	}
	for _, n := range g.Nodes {
		if expected, ok := want[n.Path]; ok {
			if expected != (record{n.OwnerOperationID, n.Kind, n.ContentSHA256}) {
				return false
			}
			delete(want, n.Path)
		}
	}
	return len(want) == 0
}

// Called only after the drain and workspace family checks. The installer
// dispatches to several kinds of drain evidence. Independently require the
// collected-checkpoint verifier for this particular owner, then match the
// protected records below the planner's pinned root to its projection.
func (p *planner) retainedCheckpointDelete(ws, owner string) bool {
	if p.ip.Config.Runtime == nil || p.env.InventoryRequest != nil || p.cp.Enrollment != EnrollmentEnrolled || p.workload == WorkloadTeardownAcceptedLoss || !operationName.MatchString(owner) {
		return false
	}
	base := ws + "/fleet/" + owner
	for _, family := range []string{"persistent-deletions", "ordinary-resume-cleanups", "checkpoint-transition-deletions"} {
		if _, err := p.fs.stat(base + "/" + family); !errors.Is(err, errAbsent) {
			return false
		}
	}
	intent, ok := p.rootRecord(base+"/checkpoint-deletions/intent.json", 512<<10, 0600)
	var command hostruntime.CheckpointCleanupCommand
	if !ok || json.Unmarshal(intent, &command) != nil || !command.Valid() || command.DiskOwnerOperationID != owner {
		return false
	}
	h, err := hostruntime.VerifyCollectedCheckpointHistory(p.ctx, filepath.Join(p.env.Root, base))
	if err != nil {
		return false
	}
	completed, ok := p.rootRecord(base+"/checkpoint-deletions/completed.json", 512<<10, 0600)
	if !ok {
		return false
	}
	binding, ok := p.rootRecord(ws+"/runtime-base-profile.json", 4096, 0600)
	if !ok {
		return false
	}
	route := func(id string) []byte {
		if _, err := p.fs.stat(base + "/" + hostruntime.FleetRetiredRouteFamily + "/" + id + ".json"); !errors.Is(err, errAbsent) {
			return nil
		}
		b, _ := p.rootRecord(ws+"/fleet/"+id+".json", 1<<20, 0600)
		return b
	}
	return retainedWarmCheckpoint(p.cp.NodeID, owner, intent, completed, binding, h, p.ip.Config.Runtime.Capacity, route)
}
