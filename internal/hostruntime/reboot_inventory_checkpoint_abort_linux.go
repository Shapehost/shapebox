//go:build linux

package hostruntime

import (
	"sort"
	"strings"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
)

// Completed ordinary-resume abort closure (CKP-102). A warm resume refused
// before its claim (incompatible_preclaim, or the D1
// execution_artifact_corrupt_preclaim integrity refusal) is fenced by the
// abort executor (abortCheckpointReceipt), which leaves exactly:
//
//   - persistent-checkpoints/<resume>.abort-intent.json, the abort command,
//   - persistent-checkpoints/<resume>.aborted.json, its receipt, and
//   - optionally the warm alias route fleet/<resume>.json that Resume wrote
//     before it was refused (checkpointPrelaunchManager accepts either).
//
// The inventory accepts the pair only as the closure the executor wrote, and
// checks every condition the executor proved, from the captured bytes:
//
//   - both records validate exactly as readCheckpointProjection validates
//     them, the receipt is the receipt of that intent (ValidFor), and the
//     owner holds at most one abort (the refusal probe refuses a second);
//   - the abort names this owner, project, machine, node, old generation
//     and old boot, and an exact retained suspended checkpoint whose source
//     exit is the abort's (checkpointPreclaimProof);
//   - the aborted resume never claimed or launched: no resume intent,
//     ownership, status, shutdown, lineage, guest-exec or runtime storage
//     record exists for it (checkpointUnlaunchedAbsent);
//   - the checkpoint is still the unclaimed source_exited revision 1
//     ownership the abort fenced;
//   - for an integrity abort, the retained bytes are exactly the bytes the
//     abort's evidence observed: root, data, manifest and the capture copy
//     equal the manifest, memory and state hash to the evidence's observed
//     digests on the provenance inodes, and the evidence names the retained
//     provenance by hash (checkpoint.ValidateDiskRecoverySnapshot, the pure
//     form of verifyDiskRecoveryLocked).
//
// The result is a closed, non-resumable record of that owner. The abort
// fence is never removed or reinterpreted: checkpointResumeFence keeps
// refusing every claim, so no graph built here makes the checkpoint
// resumable. No byte is adopted, repaired or removed; the damaged payloads
// enter the graph as observed (their digests are the evidence's), bound by
// an edge to the abort receipt that proved them.
//
// Anything partial or foreign refuses with a typed reason. A cleanup after
// the abort (checkpoint-deletions, the only writer of an integrity-marked
// receipt) and every cold recovery record stay refused: the first has no
// control-plane registration class, the second waits for CKP-10 Q6.
type inventoryCheckpointAborts struct {
	intents map[string]CheckpointAbortCommand
	aborted map[string]CheckpointAbortResult
	// checkpoints maps a checkpoint ID to the resume ID of its abort.
	checkpoints map[string]string
}

func newInventoryCheckpointAborts() *inventoryCheckpointAborts {
	return &inventoryCheckpointAborts{intents: map[string]CheckpointAbortCommand{}, aborted: map[string]CheckpointAbortResult{}, checkpoints: map[string]string{}}
}

// parse classifies one persistent-checkpoints record. It reports false for a
// leaf that is not an abort phase.
func (a *inventoryCheckpointAborts) parse(name, leaf string, owner RecoveryOwnerProfile, consume func(string, any) error) (bool, error) {
	refuse := func(reason string) (bool, error) {
		return true, &RecoveryInventoryRefusal{Reason: reason, Path: name}
	}
	switch {
	case strings.HasSuffix(leaf, ".abort-intent.json"):
		var c CheckpointAbortCommand
		if e := consume("intent", &c); e != nil {
			return true, e
		}
		if !c.Valid() || leaf != c.Resume.Identity.OperationID+".abort-intent.json" || c.Resume.ProfileSHA256 != owner.ProfileSHA256 {
			return refuse(RecoveryRefusalCheckpointAbortRecord)
		}
		a.intents[c.Resume.Identity.OperationID] = c
	case strings.HasSuffix(leaf, ".aborted.json"):
		var r CheckpointAbortResult
		if e := consume("result", &r); e != nil {
			return true, e
		}
		if !r.ValidFor(r.Command) || leaf != r.Command.Resume.Identity.OperationID+".aborted.json" {
			return refuse(RecoveryRefusalCheckpointAbortRecord)
		}
		a.aborted[r.Command.Resume.Identity.OperationID] = r
	default:
		return false, nil
	}
	return true, nil
}

// routed reports an aborted resume whose alias route inspectCheckpointAborts
// bound.
func (a *inventoryCheckpointAborts) routed(id string, routes map[string]RecoveryFleetRoute) bool {
	_, aborted := a.aborted[id]
	_, route := routes[id]
	return aborted && route
}

// forCheckpoint returns the abort that fenced checkpoint id, if any.
func (a *inventoryCheckpointAborts) forCheckpoint(id string) (CheckpointAbortResult, bool) {
	resume, ok := a.checkpoints[id]
	if !ok {
		return CheckpointAbortResult{}, false
	}
	return a.aborted[resume], true
}

// inspectCheckpointAborts binds every abort of one owner to its intent, the
// owner's retained suspended checkpoint, its route and the absence of any
// claim or launch. Ownership and payload binding happen per checkpoint in
// bindCheckpointAbort.
func (s *recoveryInventorySnapshot) inspectCheckpointAborts(q RecoveryInventoryRequest, owner RecoveryOwnerProfile, routes map[string]RecoveryFleetRoute, a *inventoryCheckpointAborts, suspended map[string]SuspendResult) error {
	base := "fleet/" + owner.OwnerOperationID + "/"
	checkpoints := base + "persistent-checkpoints/"
	ids := make([]string, 0, len(a.intents)+len(a.aborted))
	for id := range a.intents {
		if _, ok := a.aborted[id]; !ok {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalIncompleteCheckpointAbort, Path: checkpoints + id + ".abort-intent.json"}
		}
		ids = append(ids, id)
	}
	for id := range a.aborted {
		if _, ok := a.intents[id]; !ok {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalIncompleteCheckpointAbort, Path: checkpoints + id + ".aborted.json"}
		}
	}
	sort.Strings(ids)
	if len(ids) > 1 {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointAbortMultiple, Path: checkpoints + ids[1] + ".aborted.json"}
	}
	for _, id := range ids {
		intent, r := a.intents[id], a.aborted[id]
		receipt := checkpoints + id + ".aborted.json"
		refuse := func(reason string) error {
			return &RecoveryInventoryRefusal{Reason: reason, Path: receipt}
		}
		// abortCheckpointReceipt publishes the receipt of the intent it
		// wrote, and refuses any other command for the same resume.
		if intent.SHA256() != r.Command.SHA256() || !r.ValidFor(intent) {
			return refuse(RecoveryRefusalCheckpointAbortRecord)
		}
		c := r.Command
		resume := c.Resume
		source := resume.Manifest.Source
		if source.DiskOwnerOperationID != owner.OwnerOperationID || source.ProjectID != owner.ProjectID || source.MachineID != owner.MachineID || source.NodeID != q.NodeID || source.NodeGenerationSHA256 != q.OldGeneration.hash() || resume.Identity.NodeGenerationSHA256 != q.OldGeneration.hash() || c.Refusal.CurrentCompatibility.HostBootID != q.OldGeneration.BootID {
			return refuse(RecoveryRefusalCheckpointAbortBinding)
		}
		parent, ok := suspended[source.SuspendOperationID]
		if !ok || parent.Manifest.SHA256() != resume.ManifestSHA256 || parent.SourceExit != r.SourceExit {
			return refuse(RecoveryRefusalCheckpointAbortBinding)
		}
		if _, alias := routes[c.OperationID]; alias {
			return refuse(RecoveryRefusalCheckpointAbortRoute)
		}
		if route, ok := routes[id]; ok {
			sourceRoute, sourceOK := routes[source.StartOperationID]
			if !sourceOK || sourceRoute.Owner != owner.OwnerOperationID || route.Owner != owner.OwnerOperationID || !sameFleetEntry(fleetEntry(route), warmResumeRoute(fleetEntry(sourceRoute), resume)) {
				return refuse(RecoveryRefusalCheckpointAbortRoute)
			}
			s.edge("command_parent", checkpoints+id+".abort-intent.json", s.routePath(id))
		}
		if e := s.requireNeverLaunched(base, id, []string{".abort-intent.json", ".aborted.json"}, RecoveryRefusalCheckpointAbortLaunch, RecoveryRefusalCheckpointAbortLaunch); e != nil {
			return e
		}
		a.checkpoints[resume.Manifest.CheckpointID] = id
		s.edge("command_parent", checkpoints+id+".abort-intent.json", checkpoints+source.SuspendOperationID+".suspended.json")
		s.edge("command_parent", receipt, checkpoints+id+".abort-intent.json")
	}
	return nil
}

// bindCheckpointAbort binds a retained checkpoint fenced by an abort: its
// ownership must still be the unclaimed revision the abort fenced, and an
// integrity abort's damaged memory and state must be exactly the observed
// bytes of its evidence. It returns the expected memory and state artifacts
// for the payload check; for an incompatible_preclaim abort they are the
// manifest's.
func (s *recoveryInventorySnapshot) bindCheckpointAbort(base string, m checkpoint.Manifest, ownership checkpoint.Ownership, r CheckpointAbortResult, provenance []byte) (checkpoint.Artifact, checkpoint.Artifact, error) {
	ownershipPath := base + "checkpoint-artifacts/" + m.CheckpointID + ".ownership.json"
	if ownership.Phase != "source_exited" || ownership.Revision != 1 || ownership.Resume != nil || ownership.Runtime != nil || ownership.ResumeExit != nil || ownership.SourceExit == nil || *ownership.SourceExit != r.SourceExit {
		return checkpoint.Artifact{}, checkpoint.Artifact{}, &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointAbortOwnership, Path: ownershipPath}
	}
	memory, state := m.Artifacts.Memory, m.Artifacts.State
	evidence := r.Command.Refusal.Integrity
	if evidence == nil {
		return memory, state, nil
	}
	if checkpoint.ValidateDiskRecoverySnapshot(provenance, m, *evidence) != nil {
		return checkpoint.Artifact{}, checkpoint.Artifact{}, &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointAbortIntegrity, Path: base + "checkpoint-artifacts/" + m.CheckpointID + ".provenance.json"}
	}
	memory.SHA256 = evidence.Memory.ObservedSHA256
	state.SHA256 = evidence.State.ObservedSHA256
	receipt := base + "persistent-checkpoints/" + r.Command.Resume.Identity.OperationID + ".aborted.json"
	for _, name := range []string{checkpoint.MemoryFileName, checkpoint.StateFileName} {
		s.edge("command_parent", base+"checkpoint-artifacts/"+m.CheckpointID+"/"+name, receipt)
	}
	return memory, state, nil
}

// Cold recovery and damage fence records in persistent-checkpoints, refused
// by name before owner validation so the reason is deterministic.
var inventoryColdRecoverySuffixes = []string{
	".cold-claim.json", ".cold-completed.json",
	".cold-disposal-intent.json", ".cold-disposed.json",
	".cold-launch-recovery-intent.json", ".cold-launch-recovered.json",
	".cold-contained-recovery-intent.json", ".cold-contained-recovered.json",
}

const inventoryDamageFenceSuffix = ".damage-fenced.json"

// inventoryColdRecoveryFamily reports a cold recovery target family.
func inventoryColdRecoveryFamily(name string) bool {
	switch name {
	case "checkpoint-cold-recovery", "checkpoint-cold-launch-recovery", "checkpoint-cold-contained-recovery", "checkpoint-cold-disposal":
		return true
	}
	return false
}

func (s *recoveryInventorySnapshot) refuseColdRecoveryHistory() error {
	names := make([]string, 0, len(s.files))
	for name := range s.files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		parts := strings.Split(name, "/")
		if len(parts) != 4 || parts[0] != "fleet" || parts[2] != "persistent-checkpoints" {
			continue
		}
		if strings.HasSuffix(parts[3], inventoryDamageFenceSuffix) {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalDamageFence, Path: name}
		}
		for _, suffix := range inventoryColdRecoverySuffixes {
			if strings.HasSuffix(parts[3], suffix) {
				return &RecoveryInventoryRefusal{Reason: RecoveryRefusalColdRecoveryHistory, Path: name}
			}
		}
	}
	return nil
}
