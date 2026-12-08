//go:build linux

package hostruntime

import (
	"errors"
	"path"
	"sort"
	"strings"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// Completed collection is historical evidence only. Every absence accepted here
// is restricted to the exact consumed checkpoint/runtime named in both durable
// receipts; no current runtime or original owner disks are inferred absent.
func (s *recoveryInventorySnapshot) inspectCheckpointCollections(q RecoveryInventoryRequest, owner RecoveryOwnerProfile, prepared map[string]PersistentOwnership, launched map[string]LaunchedOwnership, suspended map[string]SuspendResult, resumed map[string]ResumeResult, exited map[string]checkpoint.ExitProof, history *inventoryResumeHistory) (map[string]CheckpointCollectResult, error) {
	out := map[string]CheckpointCollectResult{}
	commands := map[string]CheckpointCollectCommand{}
	base := "fleet/" + owner.OwnerOperationID + "/"
	family := base + "checkpoint-collections/"
	count := 0
	for name, file := range s.files {
		if !strings.HasPrefix(name, family) {
			continue
		}
		count++
		if count > 2048 || file.node.Size > 128<<10 {
			return nil, inventoryFailure("collection record bound")
		}
		leaf := strings.TrimPrefix(name, family)
		switch {
		case strings.HasSuffix(leaf, ".intent.json"):
			var c CheckpointCollectCommand
			if e := s.consume(name, "collection", owner.OwnerOperationID, &c); e != nil {
				return nil, e
			}
			// Version 2 collects after resume disposals. Its references are
			// accepted only once bound to the typed disposal receipts below.
			if !c.Valid() || leaf != c.Target.Manifest.CheckpointID+".intent.json" {
				return nil, inventoryFailure("collection intent identity")
			}
			commands[c.Target.Manifest.CheckpointID] = c
		case strings.HasSuffix(leaf, ".completed.json"):
			var r CheckpointCollectResult
			if e := s.consume(name, "collection", owner.OwnerOperationID, &r); e != nil {
				return nil, e
			}
			if !r.ValidFor(r.Command) || leaf != r.Command.Target.Manifest.CheckpointID+".completed.json" {
				return nil, inventoryFailure("collection completion identity")
			}
			out[r.Command.Target.Manifest.CheckpointID] = r
		default:
			return nil, inventoryFailure("unsupported collection phase")
		}
	}
	if _, exists := s.dirs[strings.TrimSuffix(family, "/")]; exists && count == 0 {
		return nil, inventoryFailure("empty interrupted collection directory")
	}
	if len(out) != len(commands) {
		return nil, inventoryFailure("incomplete collection")
	}
	// A completed checkpoint delete (CKP-102 CD1) publishes plans of its own;
	// bindCheckpointDeletionPlans binds them.
	_, deleting := s.dirs[base+checkpointCleanupFamily]
	if _, exists := s.dirs[base+"checkpoint-cleanup-files"]; exists && len(out) == 0 && !deleting {
		return nil, inventoryFailure("unbound cleanup plan directory")
	}
	consumed := map[string]bool{}
	for id, r := range out {
		c, ok := commands[id]
		if !ok || !r.ValidFor(c) || c.ProfileSHA256 != owner.ProfileSHA256 || c.NodeID != q.NodeID || c.NodeGenerationSHA256 != q.OldGeneration.hash() || c.DiskOwnerOperationID != owner.OwnerOperationID || c.MachineID != owner.MachineID || c.Target.Manifest.Source.ProjectID != owner.ProjectID {
			return nil, inventoryFailure("collection owner binding")
		}
		runtime := c.Resume.Command.Identity.OperationID
		if consumed[runtime] || runtime == owner.OwnerOperationID {
			return nil, inventoryFailure("collection runtime alias")
		}
		consumed[runtime] = true
		completed := family + id + ".completed.json"
		disposals, e := s.bindCollectionDisposals(base, completed, r, history)
		if e != nil {
			return nil, e
		}
		if snapshotHash(suspended[c.Target.Command.Source.SuspendOperationID]) != snapshotHash(c.Target) || snapshotHash(suspended[c.Successor.Command.Source.SuspendOperationID]) != snapshotHash(c.Successor) || snapshotHash(resumed[runtime]) != snapshotHash(c.Resume) || exited[runtime] != c.Successor.SourceExit || !inventoryRuntimeMatches(c.Resume.Runtime, prepared[runtime], launched[runtime]) {
			return nil, inventoryFailure("collection exact historical closure")
		}
		artifacts := base + "checkpoint-artifacts/" + id
		var ownership checkpoint.Ownership
		if e := s.consume(artifacts+".ownership.json", "ownership", owner.OwnerOperationID, &ownership); e != nil {
			return nil, e
		}
		intent, receipt, provenance := s.files[artifacts+".collection-intent.json"], s.files[artifacts+".collected.json"], s.files[artifacts+".provenance.json"]
		if intent == nil || receipt == nil || provenance == nil || checkpoint.ValidateCollectionSnapshot(intent.raw, receipt.raw, provenance.raw, r.Collection, ownership, owner.Directory.GID) != nil {
			return nil, inventoryFailure("store collection snapshot")
		}
		for _, suffix := range []string{".collection-intent.json", ".collected.json", ".provenance.json"} {
			if e := s.consume(artifacts+suffix, "collection", owner.OwnerOperationID, nil); e != nil {
				return nil, e
			}
		}
		manifest := r.Collection.Manifest
		s.files[artifacts+".collected.json"].node.Manifest = &manifest
		for _, prefix := range []string{artifacts, base + "checkpoint-captures/" + id, base + "persistent-disks/" + runtime} {
			if e := s.requireInventoryAbsent(prefix); e != nil {
				return nil, e
			}
		}
		capture := "checkpoint-captures/" + id
		captureArtifacts := map[string]checkpoint.Artifact{checkpoint.RootFileName: manifest.Artifacts.Root, checkpoint.DataFileName: manifest.Artifacts.Data, checkpoint.MemoryFileName: manifest.Artifacts.Memory, checkpoint.StateFileName: manifest.Artifacts.State}
		capturePlan, e := s.collectionCleanupPlan(base, owner.OwnerOperationID, capture, captureArtifacts, 0600, q.OldGeneration.WorkspaceDevice)
		if e != nil {
			return nil, e
		}
		backing := "persistent-disks/" + runtime + "/jails/firecracker/" + runtime + "/root"
		backingArtifacts := map[string]checkpoint.Artifact{"checkpoint-memory.bin": manifest.Artifacts.Memory, "checkpoint-state.bin": manifest.Artifacts.State}
		backingPlan, e := s.collectionCleanupPlan(base, owner.OwnerOperationID, backing, backingArtifacts, 0444, q.OldGeneration.WorkspaceDevice)
		if e != nil {
			return nil, e
		}
		if backingPlan.Directory != prepared[runtime].Jail || capturePlan.Directory == backingPlan.Directory {
			return nil, inventoryFailure("cleanup directory provenance")
		}
		dependencies := []string{family + id + ".intent.json", artifacts + ".collected.json", base + "persistent-checkpoints/" + runtime + ".resume-exited.json", base + "persistent-checkpoints/" + c.Successor.Command.Source.SuspendOperationID + ".suspended.json", base + "checkpoint-cleanup-files/" + snapshotHash(capture) + ".json", base + "checkpoint-cleanup-files/" + snapshotHash(backing) + ".json"}
		for _, dependency := range append(dependencies, disposals...) {
			s.edge("command_parent", completed, dependency)
		}
		s.edge("command_parent", artifacts+".collected.json", artifacts+".collection-intent.json")
		s.edge("command_parent", artifacts+".collection-intent.json", artifacts+".provenance.json")
	}
	return out, nil
}

// bindCollectionDisposals binds every resume disposal reference of a version 2
// collection to the exact typed disposal receipt inventoried for its retired
// attempt (persistent-checkpoints/<attempt>.resume-disposed.json, already
// bound to its retirement, plan and disposal intent). It returns the receipts'
// paths as the collection's dependencies. Version 1 has no references.
func (s *recoveryInventorySnapshot) bindCollectionDisposals(base, completed string, r CheckpointCollectResult, history *inventoryResumeHistory) ([]string, error) {
	if r.Command.Version == 1 {
		return nil, nil
	}
	var receipts []CheckpointResumeDisposalResult
	var paths []string
	for _, attempt := range r.Command.Resume.Command.RetryOwnership.RetiredAttempts {
		id := attempt.Resume.OperationID
		if d, ok := history.disposed[id]; ok {
			receipts = append(receipts, d)
			paths = append(paths, base+"persistent-checkpoints/"+id+".resume-disposed.json")
		}
	}
	if e := BindCollectionResultResumeDisposals(r, receipts); e != nil {
		reason := "collection_resume_disposal"
		var refusal *ResumeDisposalBindingRefusal
		if errors.As(e, &refusal) {
			reason += "_" + refusal.Reason
		}
		return nil, &RecoveryInventoryRefusal{Reason: reason, Path: completed}
	}
	return paths, nil
}
func (s *recoveryInventorySnapshot) requireInventoryAbsent(prefix string) error {
	for name := range s.files {
		if name == prefix || strings.HasPrefix(name, prefix+"/") {
			return inventoryFailure("completed collection retains files")
		}
	}
	for name := range s.dirs {
		if name == prefix || strings.HasPrefix(name, prefix+"/") {
			return inventoryFailure("completed collection retains directory")
		}
	}
	return nil
}
func (s *recoveryInventorySnapshot) collectionCleanupPlan(base, owner, relative string, expected map[string]checkpoint.Artifact, mode uint32, device uint64) (checkpointCleanupFiles, error) {
	var plan checkpointCleanupFiles
	name := base + "checkpoint-cleanup-files/" + snapshotHash(relative) + ".json"
	if e := s.consume(name, "collection", owner, &plan); e != nil {
		return plan, e
	}
	if plan.Version != 1 || plan.RelativeDirectory != relative || path.Clean(relative) != relative || !plan.Directory.Valid() || plan.Directory.Device != device || len(plan.Files) != len(expected) {
		return plan, inventoryFailure("cleanup plan binding")
	}
	names := make([]string, 0, len(expected))
	for n := range expected {
		names = append(names, n)
	}
	sort.Strings(names)
	objects := map[ObjectIdentity]bool{plan.Directory: true}
	for i, file := range plan.Files {
		if file.Name != names[i] || file.Artifact != expected[file.Name] || file.Mode != mode || !file.Object.Valid() || file.Object.Device != device || objects[file.Object] {
			return plan, inventoryFailure("cleanup file binding")
		}
		objects[file.Object] = true
	}
	return plan, nil
}
