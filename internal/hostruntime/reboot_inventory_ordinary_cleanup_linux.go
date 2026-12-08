//go:build linux

package hostruntime

import (
	"context"
	"path"
	"sort"
	"strings"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// Ordinary source cleanup history. Once the control plane accepts an ordinary
// source cleanup it deletes the machine and releases its reservation, but the
// owner directory keeps the protected history the cleanup executor wrote. An
// owner holding ordinary-resume-cleanups is accepted only as the exact closure
// of one completed cleanup C of its single failed ordinary resume R:
//
//   - ordinary-resume-cleanups/C.completed.json, a self-valid receipt whose
//     command names this owner as start and disk owner, embeds the exact
//     inventoried disposal receipt of R (and through it R's terminal
//     recovery) and commits to the source chain rebuilt here from the
//     retained records (ordinaryCleanupChainFrom, the executor's own rule),
//   - C.plan.json hashing to the receipt's plan digest, its 3n shards
//     C.<kind>.<id>.json each hashing to its plan reference, and the plan
//     matching the chain and preparation records (ordinaryCleanupPlanChainFrom),
//   - C.execution-NN.json records in executor order
//     (ordinaryCleanupProgressStep), the latest of which produced the receipt,
//   - every store collection the cleanup performed: the terminal checkpoint's
//     .ordinary-collection-intent.json and .ordinary-collected.json bound to
//     the authority reconstructed from the receipt and to R's untouched
//     resume_claimed ownership, and each accepted predecessor's
//     .collection-intent.json and .collected.json naming its accepted
//     consumer's runtime and successor exit, all with retained provenance
//     (checkpoint.ValidateOrdinaryTerminalCollectionSnapshot,
//     checkpoint.ValidateCollectionSnapshot), and
//   - the absence of every shard tree, of every runtime the cleanup removed,
//     and of any entry in persistent-disks, checkpoint-captures and
//     ordinary-resume-quarantine, exactly as the executor's own completion
//     check (ordinaryCleanupParentInventory) requires; the failed-copy
//     disposal's preserved objects must be exactly objects the cleanup plan
//     pinned before removing them.
//
// Anything partial (no receipt, a staged publication, a foreign or orphan
// record, a second cleanup, a later execution) is refused. The cleaned owner
// has no runtime, reservation or compute left; typed collection removes the
// remaining records and directory as storage only.
const ordinaryCleanupFamily = ordinaryCleanupJournalDirectory

type inventoryOrdinaryCleanup struct {
	result     OrdinaryResumeCleanupResult
	completed  string
	plan       ordinaryCleanupPlan
	planPath   string
	shards     map[string]ordinaryCleanupShard // by kind/id
	executions []string                        // record paths, executor order
	chain      ordinaryCleanupChain
	// collects names the checkpoints whose store collection the cleanup
	// itself performed (not an earlier typed checkpoint collection).
	collects map[string]bool
}

// removed reports a runtime the cleanup removed: the original owner and every
// accepted predecessor resume of the chain.
func (c *inventoryOrdinaryCleanup) removed(id string) bool {
	if c == nil {
		return false
	}
	if id == c.result.Command.DiskOwnerOperationID {
		return true
	}
	_, ok := c.chain.Accepted[id]
	return ok
}

// collected reports a checkpoint collected through the store by the cleanup.
func (c *inventoryOrdinaryCleanup) collected(id string) bool {
	return c != nil && c.collects[id]
}

// parseOrdinaryCleanup consumes and binds the cleanup journal itself. It
// returns nil when the owner holds no cleanup history.
func (s *recoveryInventorySnapshot) parseOrdinaryCleanup(owner RecoveryOwnerProfile, routes map[string]RecoveryFleetRoute) (*inventoryOrdinaryCleanup, error) {
	base := "fleet/" + owner.OwnerOperationID + "/"
	familyPath := base + ordinaryCleanupFamily
	directory, exists := s.dirs[familyPath]
	if !exists {
		return nil, nil
	}
	if directory.UID != 0 || directory.Mode != 0700 || (directory.GID != 0 && directory.GID != owner.Directory.GID) {
		return nil, &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_directory_owner", Path: familyPath}
	}
	for name := range s.dirs {
		if strings.HasPrefix(name, familyPath+"/") {
			return nil, &RecoveryInventoryRefusal{Reason: "incomplete_ordinary_cleanup_history", Path: name}
		}
	}
	prefix := familyPath + "/"
	var leaves []string
	for name := range s.files {
		if leaf, ok := strings.CutPrefix(name, prefix); ok {
			leaves = append(leaves, leaf)
		}
	}
	sort.Strings(leaves)
	out := &inventoryOrdinaryCleanup{shards: map[string]ordinaryCleanupShard{}, collects: map[string]bool{}}
	for _, leaf := range leaves {
		if !strings.HasSuffix(leaf, ".completed.json") {
			continue
		}
		if out.completed != "" {
			return nil, &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_multiple", Path: prefix + leaf}
		}
		out.completed = prefix + leaf
		if e := s.consume(out.completed, "result", owner.OwnerOperationID, &out.result); e != nil {
			return nil, e
		}
		if out.result.SHA256() == "" || leaf != out.result.Command.OperationID+".completed.json" {
			return nil, &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_receipt_identity", Path: out.completed}
		}
	}
	if out.completed == "" {
		// A cleanup without its receipt is pending or interrupted authority.
		return nil, &RecoveryInventoryRefusal{Reason: "incomplete_ordinary_cleanup_history", Path: familyPath}
	}
	r := out.result
	c := r.Command
	failed := c.Disposal.Command.Recovery.Command.Resume
	if c.DiskOwnerOperationID != owner.OwnerOperationID || c.StartOperationID != owner.OwnerOperationID || c.ProfileSHA256 != owner.ProfileSHA256 || failed.ProfileSHA256 != owner.ProfileSHA256 || failed.Manifest.Source.ProjectID != owner.ProjectID || failed.Manifest.Source.MachineID != owner.MachineID {
		return nil, &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_owner_binding", Path: out.completed}
	}
	if _, alias := routes[c.OperationID]; alias {
		return nil, &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_operation_alias", Path: out.completed}
	}
	// The plan and its shards, exactly as published before any removal.
	out.planPath = prefix + c.OperationID + ".plan.json"
	if e := s.consume(out.planPath, "intent", owner.OwnerOperationID, &out.plan); e != nil {
		return nil, e
	}
	if !out.plan.validFor(c) || ordinaryCleanupHash("agents-cloud/ordinary-cleanup-plan/v1", out.plan) != r.PlanSHA256 || out.plan.Amounts != r.Removed {
		return nil, &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_plan_binding", Path: out.planPath}
	}
	for _, ref := range out.plan.Shards {
		name := prefix + ordinaryCleanupShardName(c, ref.Kind, ref.ID)
		var shard ordinaryCleanupShard
		if e := s.consume(name, "intent", owner.OwnerOperationID, &shard); e != nil {
			return nil, e
		}
		if !shard.valid() || shard.Kind != ref.Kind || shard.ID != ref.ID || ordinaryCleanupHash("agents-cloud/ordinary-cleanup-shard/v1", shard) != ref.SHA256 {
			return nil, &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_shard_binding", Path: name}
		}
		out.shards[ref.Kind+"/"+ref.ID] = shard
		s.edge("command_parent", out.planPath, name)
	}
	// Execution records in executor order; the latest produced the receipt.
	progress := OrdinaryResumeCleanupProgress{Version: 1, CommandSHA256: c.SHA256()}
	var last ordinaryCleanupExecutionIntent
	for _, leaf := range leaves {
		if !strings.HasPrefix(leaf, c.OperationID+".execution-") {
			continue
		}
		name := prefix + leaf
		var record ordinaryCleanupExecutionIntent
		if e := s.consume(name, "intent", owner.OwnerOperationID, &record); e != nil {
			return nil, e
		}
		if e := ordinaryCleanupProgressStep(&progress, c, leaf, record); e != nil {
			return nil, &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_execution_history", Path: name}
		}
		if repair := record.Execution.Preparation.Repair; !repair.IsZero() {
			if _, alias := routes[repair.OperationID]; alias {
				return nil, &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_repair_alias", Path: name}
			}
		}
		if len(out.executions) > 0 {
			s.edge("command_parent", name, out.executions[len(out.executions)-1])
		}
		out.executions = append(out.executions, name)
		last = record
	}
	if !progress.ExecutionPresent || !progress.ValidFor(c) || progress.LastExecutionSHA256 != r.ExecutionSHA256 || progress.RepairGeneration != r.Preparation.Repair.Generation || !last.Execution.AcceptsResult(r) {
		return nil, &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_not_produced_by_latest_execution", Path: out.completed}
	}
	// Only these records may occupy the family: no staging, foreign, orphan or
	// second-cleanup record.
	for _, leaf := range leaves {
		if f := s.files[prefix+leaf]; f == nil || !f.used {
			return nil, &RecoveryInventoryRefusal{Reason: "incomplete_ordinary_cleanup_history", Path: prefix + leaf}
		}
	}
	// The plan was published after the first execution record of its run.
	s.edge("command_parent", out.planPath, out.executions[0])
	s.edge("command_parent", out.completed, out.planPath)
	s.edge("command_parent", out.completed, out.executions[len(out.executions)-1])
	return out, nil
}

// bindOrdinaryCleanup binds the cleanup to the owner's retained history: the
// exact disposal and terminal records, the source chain, the plan totals, and
// the absence of every removed object. It runs after the owner's records are
// parsed and before ordinary terminal and checkpoint binding.
func (s *recoveryInventorySnapshot) bindOrdinaryCleanup(ctx context.Context, owner RecoveryOwnerProfile, cleaned *inventoryOrdinaryCleanup, suspends map[string]SuspendCommand, suspended map[string]SuspendResult, resumes map[string]ResumeCommand, resumed map[string]ResumeResult, prepared map[string]PersistentOwnership, collected map[string]CheckpointCollectResult, restarts map[string]map[string]restartRecord, history *inventoryResumeHistory, ordinary *inventoryOrdinaryHistory) error {
	base := "fleet/" + owner.OwnerOperationID + "/"
	c := cleaned.result.Command
	failed := c.Disposal.Command.Recovery.Command.Resume.Identity.OperationID
	refuse := func(reason string) error {
		return &RecoveryInventoryRefusal{Reason: reason, Path: cleaned.completed}
	}
	// The cleaned owner held exactly one failed ordinary resume, recovered and
	// disposed, and no never-launched resume retirement.
	disposed, ok := ordinary.disposed[failed]
	if !ok || len(ordinary.disposed) != 1 || len(ordinary.terminals) != 1 || disposed.SHA256() != c.Disposal.SHA256() || ordinary.terminals[failed].SHA256() != c.Disposal.Command.Recovery.SHA256() {
		return refuse("ordinary_cleanup_disposal_binding")
	}
	if len(history.intents) != 0 || len(history.retired) != 0 || len(history.disposed) != 0 {
		return refuse("ordinary_cleanup_resume_retirement")
	}
	owners := map[string]checkpoint.Ownership{}
	for id, result := range suspended {
		f := s.files[base+"checkpoint-artifacts/"+result.Manifest.CheckpointID+".ownership.json"]
		if f == nil {
			return refuse("ordinary_cleanup_checkpoint_ownership")
		}
		var o checkpoint.Ownership
		if decode(f.raw, &o) != nil {
			return refuse("ordinary_cleanup_checkpoint_ownership")
		}
		owners[id] = o
	}
	g := checkpointProjection{suspends: suspends, suspended: suspended, resumes: resumes, resumed: resumed, owners: owners, ordinaryTerminals: ordinary.terminals, ordinaryDisposed: ordinary.disposed}
	readPrepared := func(id string) (PersistentOwnership, error) {
		p, ok := prepared[id]
		if !ok {
			return p, ErrRecoveryRequired
		}
		return p, nil
	}
	chain, e := ordinaryCleanupChainFrom(ctx, owner.ProfileSHA256, c, g, ordinaryCleanupChainSources{
		collected: func(id string) (*CheckpointCollectResult, error) {
			if r, ok := collected[id]; ok {
				return &r, nil
			}
			return nil, nil
		},
		prepared: readPrepared,
		lineageEmpty: func() error {
			if len(restarts) != 0 {
				return ErrRecoveryRequired
			}
			return nil
		},
	})
	if e != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return refuse("ordinary_cleanup_chain")
	}
	cleaned.chain = chain
	if ordinaryCleanupPlanChainFrom(c, chain, cleaned.plan, readPrepared) != nil {
		return refuse("ordinary_cleanup_plan_chain")
	}
	for _, item := range chain.Suspended {
		if _, ok := chain.Collected[item.Manifest.CheckpointID]; !ok {
			cleaned.collects[item.Manifest.CheckpointID] = true
		}
	}
	// Every shard tree is gone (verifyOrdinaryCleanupAbsent).
	for _, shard := range cleaned.shards {
		family := "persistent-disks/"
		switch shard.Kind {
		case "checkpoint":
			family = "checkpoint-artifacts/"
		case "capture":
			family = "checkpoint-captures/"
		}
		if e := s.requireInventoryAbsent(base + family + shard.ID); e != nil {
			return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_shard_remains", Path: base + family + shard.ID}
		}
	}
	// The parent families hold nothing else (ordinaryCleanupParentInventory
	// with complete=true), and the store holds no payload directory.
	for _, family := range []string{"persistent-disks", "checkpoint-captures", ordinaryQuarantineFamily, "checkpoint-artifacts"} {
		directory, exists := s.dirs[base+family]
		if exists && (directory.UID != 0 || directory.Mode != 0700) {
			return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_parent_directory", Path: base + family}
		}
		for name := range s.dirs {
			if strings.HasPrefix(name, base+family+"/") {
				return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_parent_not_empty", Path: name}
			}
		}
		if family == "checkpoint-artifacts" {
			continue
		}
		for name := range s.files {
			if strings.HasPrefix(name, base+family+"/") {
				return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_parent_not_empty", Path: name}
			}
		}
	}
	// No ordinary runtime record survives a removed runtime.
	for id := range prepared {
		if cleaned.removed(id) || id == failed {
			continue
		}
		return refuse("ordinary_cleanup_foreign_runtime")
	}
	s.edge("command_parent", cleaned.executions[0], base+"persistent-checkpoints/"+failed+".ordinary-disposed.json")
	return nil
}

// ordinaryCleanupPreservedBound binds the failed-copy disposal's preserved
// objects to the cleanup that later removed them: each must be exactly an
// object of the shard that covered its tree when the cleanup plan was taken.
// A source runtime removed earlier by a typed checkpoint collection has an
// empty shard and is accepted as absent only for that exact collection.
func (c *inventoryOrdinaryCleanup) ordinaryCleanupPreservedBound(preserved []resumeRetirementObject) error {
	cmd := c.result.Command
	for _, o := range preserved {
		parts := strings.Split(o.Name, "/")
		if len(parts) < 2 {
			return inventoryFailure("ordinary cleanup preserved object")
		}
		kind := ""
		switch {
		case parts[0] == "checkpoint-artifacts":
			kind = "checkpoint"
		case parts[0] == "persistent-disks" && parts[1] == cmd.DiskOwnerOperationID:
			kind = "original"
		case parts[0] == "persistent-disks":
			kind = "source"
		default:
			return inventoryFailure("ordinary cleanup preserved object")
		}
		shard, ok := c.shards[kind+"/"+parts[1]]
		if !ok {
			return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_preserved_unplanned", Path: o.Name}
		}
		rest := "."
		if len(parts) > 2 {
			rest = path.Join(parts[2:]...)
		}
		found := false
		for _, object := range shard.Objects {
			if object.Name != rest {
				continue
			}
			found = true
			if object.Device != o.Device || object.Inode != o.Inode || object.Mode != o.Mode || object.UID != o.UID || object.GID != o.GID {
				return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_preserved_object", Path: o.Name}
			}
			if o.Mode&unix.S_IFMT == unix.S_IFREG && (object.Bytes != o.Bytes || object.MtimeNS != o.MtimeNS || object.CtimeNS != o.CtimeNS) {
				return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_preserved_object", Path: o.Name}
			}
		}
		if found {
			continue
		}
		absent := false
		if kind == "source" && len(shard.Objects) == 0 {
			for _, r := range c.chain.Collected {
				if r.Command.Resume.Command.Identity.OperationID == parts[1] {
					absent = true
				}
			}
		}
		if !absent {
			return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_preserved_unplanned", Path: o.Name}
		}
	}
	return nil
}

// bindCheckpoint binds one checkpoint the cleanup collected through the store:
// its ownership, both collection records and the retained provenance. The
// terminal checkpoint keeps its exact resume_claimed ownership; an accepted
// predecessor is retired by its accepted consumer with that consumer's
// successor exit.
func (s *recoveryInventorySnapshot) bindOrdinaryCleanupCheckpoint(owner RecoveryOwnerProfile, cleaned *inventoryOrdinaryCleanup, suspendID string, result SuspendResult, suspended map[string]SuspendResult, ordinary *inventoryOrdinaryHistory) error {
	base := "fleet/" + owner.OwnerOperationID + "/"
	m := result.Manifest
	artifacts := base + "checkpoint-artifacts/" + m.CheckpointID
	c := cleaned.result.Command
	recovery := c.Disposal.Command.Recovery
	var ownership checkpoint.Ownership
	if e := s.consume(artifacts+".ownership.json", "ownership", owner.OwnerOperationID, &ownership); e != nil {
		return e
	}
	if !ownership.ValidFor(m) || ownership.SourceExit == nil || *ownership.SourceExit != result.SourceExit {
		return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_checkpoint_ownership", Path: artifacts + ".ownership.json"}
	}
	provenance := s.files[artifacts+".provenance.json"]
	if provenance == nil {
		return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_store_collection", Path: artifacts + ".provenance.json"}
	}
	var intentPath, receiptPath string
	if m.CheckpointID == recovery.Command.Resume.Manifest.CheckpointID {
		intentPath, receiptPath = artifacts+".ordinary-collection-intent.json", artifacts+".ordinary-collected.json"
		intent, receipt := s.files[intentPath], s.files[receiptPath]
		authority := checkpoint.OrdinaryTerminalCollectionAuthority{Version: 1, OperationID: c.OperationID, OwnershipSHA256: checkpoint.OwnershipSHA256(recovery.Command.ExpectedOwnership), RecoverySHA256: recovery.SHA256(), DisposalSHA256: c.Disposal.SHA256(), TerminalAt: c.Disposal.CompletedAt}
		if intent == nil || receipt == nil {
			return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_store_collection", Path: receiptPath}
		}
		collected, e := checkpoint.ValidateOrdinaryTerminalCollectionSnapshot(intent.raw, receipt.raw, provenance.raw, authority, ownership, owner.Directory.GID)
		if e != nil || !collected.Manifest.Equal(m) {
			return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_store_collection", Path: receiptPath}
		}
		// The failed claimant stays the exact resume_claimed ownership.
		if handled, e := ordinary.bindOwnership(base, m, ownership, s); e != nil {
			return e
		} else if !handled {
			return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_checkpoint_ownership", Path: artifacts + ".ownership.json"}
		}
	} else {
		intentPath, receiptPath = artifacts+".collection-intent.json", artifacts+".collected.json"
		intent, receipt := s.files[intentPath], s.files[receiptPath]
		if intent == nil || receipt == nil {
			return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_store_collection", Path: receiptPath}
		}
		var collected checkpoint.CollectionReceipt
		if decode(receipt.raw, &collected) != nil || collected.Version != 1 || len(collected.ResumeDisposals) != 0 || collected.Integrity != nil || !collected.Manifest.Equal(m) || checkpoint.ValidateCollectionSnapshot(intent.raw, receipt.raw, provenance.raw, collected, ownership, owner.Directory.GID) != nil {
			return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_store_collection", Path: receiptPath}
		}
		// verifyOrdinaryCleanupCollections: retired by its accepted consumer,
		// whose recorded exit is a successor's source exit.
		accepted, ok := ResumeResult{}, false
		if ownership.Resume != nil {
			accepted, ok = cleaned.chain.Accepted[ownership.Resume.OperationID]
		}
		if !ok || *ownership.Resume != accepted.Command.ResumeIdentity() || ownership.Phase != "retired" || ownership.Runtime == nil || *ownership.Runtime != accepted.Runtime || ownership.ResumeExit == nil || len(ownership.RetiredAttempts) != 0 {
			return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_checkpoint_ownership", Path: artifacts + ".ownership.json"}
		}
		matched := false
		for _, successor := range suspended {
			if successor.SourceExit == *ownership.ResumeExit {
				matched = true
			}
		}
		if !matched {
			return &RecoveryInventoryRefusal{Reason: "ordinary_cleanup_checkpoint_ownership", Path: artifacts + ".ownership.json"}
		}
		s.edge("command_parent", artifacts+".ownership.json", base+"persistent-checkpoints/"+ownership.Resume.OperationID+".resumed.json")
	}
	for _, name := range []string{intentPath, receiptPath, artifacts + ".provenance.json"} {
		if e := s.consume(name, "collection", owner.OwnerOperationID, nil); e != nil {
			return e
		}
	}
	manifest := m
	s.files[receiptPath].node.Manifest = &manifest
	s.edge("manifest_parent", receiptPath, base+"persistent-checkpoints/"+suspendID+".suspended.json")
	s.edge("command_parent", receiptPath, intentPath)
	s.edge("command_parent", intentPath, artifacts+".provenance.json")
	s.edge("command_parent", intentPath, cleaned.executions[0])
	s.edge("command_parent", cleaned.completed, receiptPath)
	return nil
}
