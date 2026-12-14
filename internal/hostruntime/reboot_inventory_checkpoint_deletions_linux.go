//go:build linux

package hostruntime

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// Checkpoint-deleted owner adapter (CKP-102 remainder 2; design
// docs/design/reboot-checkpoint-deleted-owner.md §3, slice CD1). The only
// writer is PersistentManager.CleanupCheckpoint, under the owner's profile
// lock and the exec retirement fence, after checkpointCleanupAuthorityMatches
// accepted its command c against the owner's inactive checkpoint projection:
//
//  1. mkdir checkpoint-deletions (0700) and write intent.json (writeExclusive:
//     json.Marshal(c), file and directory fsync; a failed write or data fsync
//     empties the file);
//  2. for every pin of c, retire and collect the checkpoint in the owner
//     store (RetireDamaged and CollectDamaged for the pin c's own abort names
//     with D1 integrity evidence, Retire and Collect otherwise), then remove
//     its capture under an exact-inode plan in checkpoint-cleanup-files;
//  3. remove every resumed runtime's backing under its plan, then every
//     runtime's persistent-disks tree;
//  4. require every pin's collection receipt to match its integrity, and
//     write completed.json, the canonical CheckpointCleanupResult of c.
//
// So the only closed state is exactly that pair beside the store's closed
// collection of every pin and no runtime, capture or payload directory. Every
// pin is read by the one reader the command assigns it (design §3.3): the
// integrity-marked reader (checkpoint.ValidateDamagedCollectionSnapshot)
// exactly for the pin c's abort names with integrity evidence, which must
// also be the evidence the completed abort closure of this owner bound
// (#675), and the strict reader (checkpoint.ValidateCollectionSnapshot) with
// a version 1, unmarked receipt for every other pin. A pin a typed checkpoint
// collection collected earlier stays that adapter's.
//
// Version 1 scope (design §2): the command carries no cold field, and the
// owner holds no resume retirement, ordinary resume recovery, settled
// suspend, restricted-network resume, restore or import history; each needs
// its own composition and refuses RecoveryRefusalCheckpointDeletedOwnerHistory.
// The guest file and exec retirement families are composed exactly as for a
// deleted owner (CKP-06 D2): a guest file intent must name a start with a
// stop record, so one that names a start a suspend ended refuses (fail
// closed). The adapter reads records only; it neither completes a delete nor
// infers that cgroups or namespaces are absent.

// checkpointDeletedOwnerFamilies is the family allowlist of a
// checkpoint-deleted owner (design §3.4, version 1).
var checkpointDeletedOwnerFamilies = map[string]bool{
	"persistent":                true,
	"persistent-lineage":        true,
	"persistent-ownership":      true,
	"persistent-disks":          true,
	persistentShutdownFamily:    true,
	"guest-exec":                true,
	"guest-exec-jobs":           true,
	fleetRetiredRouteFamily:     true,
	tenantNetworkReleasedFamily: true,
	guestFileFamily:             true,
	execRetirementFamily:        true,
	"persistent-checkpoints":    true,
	"checkpoint-artifacts":      true,
	"checkpoint-captures":       true,
	"checkpoint-cleanup-files":  true,
	"checkpoint-collections":    true,
	checkpointCleanupFamily:     true,
}

// checkpointDeletedOwnerPhases are the persistent-checkpoints records a
// version 1 checkpoint-deleted owner may hold: whole suspends and resumes,
// the exit of a resumed runtime a later suspend ended, and at most one
// completed pre-claim abort.
var checkpointDeletedOwnerPhases = []string{".suspend-intent.json", ".suspended.json", ".resume-intent.json", ".resumed.json", ".resume-exited.json", ".abort-intent.json", ".aborted.json"}

// inventoryCheckpointDeletion is an owner bound to its completed checkpoint
// delete.
type inventoryCheckpointDeletion struct {
	command   CheckpointCleanupCommand
	result    CheckpointCleanupResult
	intent    string
	completed string
	pins      map[string]CheckpointPin
}

// removed reports a prepared runtime whose persistent-disks tree the delete
// removed: every runtime of the owner (the directory must be empty).
func (d *inventoryCheckpointDeletion) removed(string) bool { return d != nil }

// collected reports a checkpoint the delete pinned.
func (d *inventoryCheckpointDeletion) collected(id string) bool {
	if d == nil {
		return false
	}
	_, ok := d.pins[id]
	return ok
}

// parseCheckpointDeletion validates the owner's checkpoint-deletions family:
// the journal, its binding to the owner, node and old generation, the
// family allowlist and the absence of every object the delete removed. The
// authority check and the per-pin store binding run later, once the owner's
// checkpoint records are parsed (bindCheckpointDeletionAuthority,
// bindCheckpointDeletionPin, bindCheckpointDeletionPlans). It returns nil when
// the owner holds no checkpoint delete.
func (s *recoveryInventorySnapshot) parseCheckpointDeletion(q RecoveryInventoryRequest, owner RecoveryOwnerProfile, routes map[string]RecoveryFleetRoute, stops map[string]PersistentStatus) (*inventoryCheckpointDeletion, error) {
	base := "fleet/" + owner.OwnerOperationID + "/"
	family := base + checkpointCleanupFamily
	directory, exists := s.dirs[family]
	if !exists {
		return nil, nil
	}
	record := func(name string) error {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointDeletionRecord, Path: name}
	}
	unfinished := func(name string) error {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedCheckpointDeletion, Path: name}
	}
	if directory.UID != 0 || directory.Mode != 0700 || (directory.GID != 0 && directory.GID != owner.Directory.GID) {
		return nil, record(family)
	}
	for name := range s.dirs {
		if strings.HasPrefix(name, family+"/") {
			return nil, record(name)
		}
	}
	for name := range s.special {
		if strings.HasPrefix(name, family+"/") {
			return nil, record(name)
		}
	}
	intent, completed := family+"/intent.json", family+"/completed.json"
	count := 0
	for name, f := range s.files {
		if !strings.HasPrefix(name, family+"/") {
			continue
		}
		count++
		if (name != intent && name != completed) || f.raw == nil || f.node.UID != 0 || f.node.Mode != 0600 || f.node.Links != 1 || f.node.Size > checkpointDeletionRecordBound {
			return nil, record(name)
		}
	}
	if count == 0 {
		return nil, unfinished(family)
	}
	if s.files[intent] == nil {
		return nil, record(completed)
	}
	// Only the writer's canonical encoding is accepted. An empty or
	// undecodable record is torn (writeExclusive empties a record whose
	// write or data fsync failed); a decodable record that is not the
	// canonical encoding of a valid record is a substitution.
	canonical := func(name string, out any) error {
		raw := s.files[name].raw
		if decode(raw, out) != nil {
			return unfinished(name)
		}
		if encoded, e := json.Marshal(out); e != nil || !bytes.Equal(encoded, raw) {
			return record(name)
		}
		return nil
	}
	var c CheckpointCleanupCommand
	if e := canonical(intent, &c); e != nil {
		return nil, e
	}
	if !c.Valid() {
		return nil, record(intent)
	}
	if s.files[completed] == nil {
		return nil, unfinished(intent)
	}
	var z CheckpointCleanupResult
	if e := canonical(completed, &z); e != nil {
		return nil, e
	}
	// ValidFor also requires z.Command byte-equal to the intent.
	if !z.ValidFor(c) {
		return nil, record(completed)
	}
	if c.Cold != nil || c.Disposal != nil || c.LaunchRecovery != nil || c.ContainedRecovery != nil {
		return nil, &RecoveryInventoryRefusal{Reason: RecoveryRefusalColdRecoveryHistory, Path: completed}
	}
	// The command names this owner, its machine, this node and the old
	// generation; its start is a route of the owner with the command's
	// digest; the delete operation is a control-plane operation of its own.
	start, routed := routes[c.StartOperationID]
	if c.DiskOwnerOperationID != owner.OwnerOperationID || c.MachineID != owner.MachineID || c.ProfileSHA256 != owner.ProfileSHA256 || c.NodeID != q.NodeID || c.NodeGenerationSHA256 != q.OldGeneration.hash() || !routed || start.Owner != owner.OwnerOperationID || start.CommandSHA256 != c.StartCommandSHA256 {
		return nil, record(completed)
	}
	if _, alias := routes[c.OperationID]; alias || c.OperationID == owner.OwnerOperationID {
		return nil, record(completed)
	}
	for name := range s.special {
		if strings.HasPrefix(name, base) {
			return nil, &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointDeletedOwnerStorageRemains, Path: name}
		}
	}
	// The writer removed every runtime tree, every capture and every
	// published payload directory before completed.json.
	for _, names := range []map[string]bool{s.dirNames(base + "persistent-disks/"), s.fileNames(base + "persistent-disks/"), s.dirNames(base + "checkpoint-captures/"), s.fileNames(base + "checkpoint-captures/"), s.dirNames(base + "checkpoint-artifacts/")} {
		if name, ok := firstInventoryName(names); ok {
			return nil, &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointDeletedOwnerStorageRemains, Path: name}
		}
	}
	// Exec retirement and guest files, composed as for a deleted owner.
	if e := s.inspectDeletedOwnerFamilies(base, stops); e != nil {
		return nil, e
	}
	d := &inventoryCheckpointDeletion{command: c, result: z, intent: intent, completed: completed, pins: map[string]CheckpointPin{}}
	for _, pin := range c.Checkpoints {
		d.pins[pin.CheckpointID] = pin
	}
	if e := s.consume(intent, "intent", owner.OwnerOperationID, nil); e != nil {
		return nil, e
	}
	if e := s.consume(completed, "result", owner.OwnerOperationID, nil); e != nil {
		return nil, e
	}
	s.edge("command_parent", intent, s.routePath(c.StartOperationID))
	s.edge("command_parent", completed, intent)
	return d, nil
}

// checkpointDeletionScope is the name-only scope of a checkpoint-deleted
// owner whose delete wrote completed.json (design §3.4 and §3.5). It runs
// before any record of the owner is parsed, so history this class does not
// compose refuses with its typed reason before its own adapter judges it.
func (s *recoveryInventorySnapshot) checkpointDeletionScope(owner RecoveryOwnerProfile) error {
	base := "fleet/" + owner.OwnerOperationID + "/"
	if _, ok := s.dirs[base+checkpointCleanupFamily]; !ok || s.files[base+checkpointCleanupFamily+"/completed.json"] == nil {
		return nil
	}
	record := func(name string) error {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointDeletionRecord, Path: name}
	}
	// Two authorities over one owner: a machine delete or an ordinary
	// cleanup beside the checkpoint delete (design F8).
	for _, other := range []string{persistentDeletionFamily, ordinaryCleanupFamily} {
		if _, ok := s.dirs[base+other]; ok {
			return record(base + other)
		}
	}
	// Only the version 1 families, and in persistent-checkpoints only the
	// version 1 phases, may lie beside the delete.
	beside := s.dirNames(base)
	for name := range s.fileNames(base) {
		beside[name] = true
	}
	names := make([]string, 0, len(beside))
	for name := range beside {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		parts := strings.Split(strings.TrimPrefix(name, base), "/")
		if !checkpointDeletedOwnerFamilies[parts[0]] {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointDeletedOwnerHistory, Path: base + parts[0]}
		}
		if parts[0] == "persistent-checkpoints" && len(parts) == 2 && !checkpointDeletedOwnerPhase(parts[1]) && !s.teardownStopPhase(parts[1]) {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointDeletedOwnerHistory, Path: name}
		}
	}
	return nil
}

// firstInventoryName is the lexicographically first name of names, so a
// refusal names the same path on every run.
func firstInventoryName(names map[string]bool) (string, bool) {
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	sort.Strings(sorted)
	if len(sorted) == 0 {
		return "", false
	}
	return sorted[0], true
}

func checkpointDeletedOwnerPhase(leaf string) bool {
	for _, suffix := range checkpointDeletedOwnerPhases {
		if inventoryPhaseID(leaf, suffix) {
			return true
		}
	}
	return false
}

// bindCheckpointDeletionAuthority applies the writer's own authority rule
// (checkpointCleanupAuthorityMatches) to the owner's inventoried checkpoint
// history: the command pins exactly every completed suspend, starts from the
// latest runtime, and carries exactly the owner's completed abort, if any.
// The history holds no resume retirement or ordinary recovery (version 1
// scope), so no disposal references enter the projection.
func (s *recoveryInventorySnapshot) bindCheckpointDeletionAuthority(d *inventoryCheckpointDeletion, owner RecoveryOwnerProfile, suspends map[string]SuspendCommand, suspended map[string]SuspendResult, resumes map[string]ResumeCommand, resumed map[string]ResumeResult, aborts *inventoryCheckpointAborts) error {
	g := checkpointProjection{present: len(suspends) != 0, suspends: suspends, suspended: suspended, resumes: resumes, resumed: resumed, aborts: aborts.intents, aborted: aborts.aborted, owners: map[string]checkpoint.Ownership{}}
	if !checkpointCleanupAuthorityMatches(d.command, owner.ProfileSHA256, g) {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointDeletionRecord, Path: d.completed}
	}
	return nil
}

// bindCheckpointDeletionPin binds one checkpoint the delete pinned and
// collected through the store: its retired ownership, its collection intent
// and receipt read by the reader the command assigns the pin, and the
// retained provenance. A pin the command's own abort names carries that
// abort's D1 integrity evidence, which must also be the evidence the owner's
// completed abort closure bound.
func (s *recoveryInventorySnapshot) bindCheckpointDeletionPin(owner RecoveryOwnerProfile, d *inventoryCheckpointDeletion, suspendID string, result SuspendResult, abort *CheckpointAbortResult, resumes map[string]ResumeCommand, resumed map[string]ResumeResult, exited map[string]checkpoint.ExitProof) error {
	base := "fleet/" + owner.OwnerOperationID + "/"
	m := result.Manifest
	artifacts := base + "checkpoint-artifacts/" + m.CheckpointID
	refuse := func(name string) error {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointDeletionRecord, Path: name}
	}
	pin := d.pins[m.CheckpointID]
	if pin.ManifestSHA256 != m.SHA256() {
		return refuse(d.completed)
	}
	integrity := checkpointCleanupIntegrity(d.command, pin)
	// The abort fences exactly this checkpoint; the command carries that
	// same abort (the authority rule already bound it to the owner's).
	if (abort != nil) != (d.command.Abort != nil && d.command.Abort.Command.Resume.Manifest.CheckpointID == m.CheckpointID) {
		return refuse(d.completed)
	}
	if abort != nil && snapshotHash(*abort) != snapshotHash(*d.command.Abort) {
		return refuse(d.completed)
	}
	var ownership checkpoint.Ownership
	if e := s.consume(artifacts+".ownership.json", "ownership", owner.OwnerOperationID, &ownership); e != nil {
		return e
	}
	if !ownership.ValidFor(m) || ownership.Phase != "retired" || ownership.SourceExit == nil || *ownership.SourceExit != result.SourceExit || len(ownership.RetiredAttempts) != 0 {
		return refuse(artifacts + ".ownership.json")
	}
	if s.teardown {
		if head, ok := resumed[d.command.StartOperationID]; ok && head.Command.Manifest.CheckpointID == m.CheckpointID &&
			(ownership.Resume == nil || *ownership.Resume != head.Command.ResumeIdentity() || ownership.Runtime == nil) {
			return refuse(artifacts + ".ownership.json")
		}
	}
	if ownership.Resume != nil {
		// Retired by its accepted consumer, whose exit a later suspend
		// ended (the exited loop binds it to exactly one successor).
		resume, ok := resumes[ownership.Resume.OperationID]
		done, completed := resumed[ownership.Resume.OperationID]
		exit, gone := exited[ownership.Resume.OperationID]
		if !ok || !completed || *ownership.Resume != resume.ResumeIdentity() || ownership.ResumeExit == nil || !gone || exit != *ownership.ResumeExit || (ownership.Runtime != nil && *ownership.Runtime != done.Runtime) {
			return refuse(artifacts + ".ownership.json")
		}
		s.edge("command_parent", artifacts+".ownership.json", base+"persistent-checkpoints/"+ownership.Resume.OperationID+".resumed.json")
	}
	intentPath, receiptPath, provenancePath := artifacts+".collection-intent.json", artifacts+".collected.json", artifacts+".provenance.json"
	in, receipt, provenance := s.files[intentPath], s.files[receiptPath], s.files[provenancePath]
	if in == nil || receipt == nil || provenance == nil {
		return refuse(receiptPath)
	}
	var collected checkpoint.CollectionReceipt
	if decode(receipt.raw, &collected) != nil || collected.Version != 1 || len(collected.ResumeDisposals) != 0 || !collected.Manifest.Equal(m) {
		return refuse(receiptPath)
	}
	// One reader per pin, chosen by the command, never by the record.
	if integrity != nil {
		if abort == nil || abort.Command.Refusal.Integrity == nil || *abort.Command.Refusal.Integrity != *integrity || checkpoint.ValidateDamagedCollectionSnapshot(in.raw, receipt.raw, provenance.raw, collected, *integrity, ownership, owner.Directory.GID) != nil {
			return refuse(receiptPath)
		}
	} else if collected.Integrity != nil || checkpoint.ValidateCollectionSnapshot(in.raw, receipt.raw, provenance.raw, collected, ownership, owner.Directory.GID) != nil {
		return refuse(receiptPath)
	}
	for _, name := range []string{intentPath, receiptPath, provenancePath} {
		if e := s.consume(name, "collection", owner.OwnerOperationID, nil); e != nil {
			return e
		}
	}
	manifest := m
	s.files[receiptPath].node.Manifest = &manifest
	s.edge("manifest_parent", receiptPath, base+"persistent-checkpoints/"+suspendID+".suspended.json")
	s.edge("command_parent", receiptPath, intentPath)
	s.edge("command_parent", intentPath, provenancePath)
	s.edge("command_parent", intentPath, d.intent)
	s.edge("command_parent", d.completed, receiptPath)
	if abort != nil {
		s.edge("command_parent", intentPath, base+"persistent-checkpoints/"+abort.Command.Resume.Identity.OperationID+".aborted.json")
	}
	return nil
}

// bindCheckpointDeletionPlans binds the exact-inode removal plans the delete
// published before removing each pin's capture and each resumed runtime's
// backing (checkpointRemoveCapture, checkpointRemoveBacking). A typed
// checkpoint collection that ran earlier published the same plans; those it
// already bound. Every other plan the delete must have written is required,
// and nothing else may occupy the family (the walk refuses an unconsumed
// record).
func (s *recoveryInventorySnapshot) bindCheckpointDeletionPlans(q RecoveryInventoryRequest, owner RecoveryOwnerProfile, d *inventoryCheckpointDeletion, suspended map[string]SuspendResult, resumed map[string]ResumeResult) error {
	base := "fleet/" + owner.OwnerOperationID + "/"
	type plan struct {
		relative  string
		artifacts map[string]checkpoint.Artifact
		mode      uint32
	}
	var plans []plan
	for _, r := range suspended {
		m := r.Manifest
		plans = append(plans, plan{"checkpoint-captures/" + m.CheckpointID, map[string]checkpoint.Artifact{checkpoint.RootFileName: m.Artifacts.Root, checkpoint.DataFileName: m.Artifacts.Data, checkpoint.MemoryFileName: m.Artifacts.Memory, checkpoint.StateFileName: m.Artifacts.State}, 0600})
	}
	for id, r := range resumed {
		m := r.Command.Manifest
		plans = append(plans, plan{"persistent-disks/" + id + "/jails/firecracker/" + id + "/root", map[string]checkpoint.Artifact{"checkpoint-memory.bin": m.Artifacts.Memory, "checkpoint-state.bin": m.Artifacts.State}, 0444})
	}
	sort.Slice(plans, func(i, j int) bool { return plans[i].relative < plans[j].relative })
	for _, p := range plans {
		name := base + "checkpoint-cleanup-files/" + snapshotHash(p.relative) + ".json"
		f := s.files[name]
		if f == nil {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointDeletionRecord, Path: name}
		}
		if f.used {
			// Bound by the earlier typed collection's adapter.
			continue
		}
		if _, e := s.collectionCleanupPlan(base, owner.OwnerOperationID, p.relative, p.artifacts, p.mode, q.OldGeneration.WorkspaceDevice); e != nil {
			return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointDeletionRecord, Path: name}
		}
		s.edge("command_parent", name, d.intent)
		s.edge("command_parent", d.completed, name)
	}
	return nil
}
