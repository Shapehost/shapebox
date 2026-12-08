//go:build linux

package hostruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// Ordinary launched-resume recovery and failed-copy disposal history. A
// launched ordinary V1 resume R that was never acknowledged is accepted only
// as the exact closure the protected executors write:
//
//   - persistent-checkpoints/R.resume-intent.json (the claimed command),
//   - persistent-ownership/R.{prepared,launched}.json, equal to the recovery
//     command's comparison records,
//   - one or more execution records: R.ordinary-execution-intent.json and/or
//     <repair>.ordinary-repair-intent.json, in executor order, the latest of
//     which produced the receipt,
//   - persistent-checkpoints/R.ordinary-terminal-intent.json (the fence),
//   - ordinary-resume-recovery/R.inventory.json (the six pinned objects),
//   - persistent-checkpoints/R.ordinary-terminal.json (the terminal receipt),
//   - the warm alias route fleet/R.json and the checkpoint's untouched
//     resume_claimed ownership, and
//   - either the retained failed copy persistent-disks/R matching the pinned
//     inventory object by object, or, after failed-copy disposal, its absence
//     with ordinary-resume-disposals/R.json (the plan),
//     ordinary-resume-disposals/R.execution-NN.json and
//     persistent-checkpoints/R.ordinary-disposed.json, an empty
//     ordinary-resume-quarantine and the exact preserved source objects.
//
// No resume acknowledgement, exit, successor or collection may exist for R.
// Anything partial (an execution, fence or inventory without its receipt, a
// disposal plan without its result, a staged publication, a quarantined tree)
// is refused. Completed source cleanup (ordinary-resume-cleanups and the
// ordinary terminal checkpoint collection) is bound in
// reboot_inventory_ordinary_cleanup_linux.go.
const (
	ordinaryRecoveryFamily   = "ordinary-resume-recovery"
	ordinaryDisposalFamily   = "ordinary-resume-disposals"
	ordinaryQuarantineFamily = "ordinary-resume-quarantine"
)

type inventoryOrdinaryHistory struct {
	executions map[string]OrdinaryResumeRecoveryExecution       // by resume
	repairs    map[string]OrdinaryResumeRecoveryRepairExecution // by repair
	fences     map[string]OrdinaryResumeRecoveryCommand         // by resume
	terminals  map[string]OrdinaryResumeRecoveryResult          // by resume
	disposed   map[string]OrdinaryResumeDisposalResult          // by resume
	// bound records each terminal whose checkpoint ownership is still its
	// exact resume_claimed expected ownership.
	bound map[string]bool
	// cleaned is the owner's completed source cleanup, if any: it removed
	// the disposal's preserved objects, which are then bound to its plan.
	cleaned *inventoryOrdinaryCleanup
}

func newInventoryOrdinaryHistory() *inventoryOrdinaryHistory {
	return &inventoryOrdinaryHistory{executions: map[string]OrdinaryResumeRecoveryExecution{}, repairs: map[string]OrdinaryResumeRecoveryRepairExecution{}, fences: map[string]OrdinaryResumeRecoveryCommand{}, terminals: map[string]OrdinaryResumeRecoveryResult{}, disposed: map[string]OrdinaryResumeDisposalResult{}, bound: map[string]bool{}}
}

// parse classifies one persistent-checkpoints record. It reports false for a
// leaf that is not an ordinary recovery or disposal phase.
func (h *inventoryOrdinaryHistory) parse(leaf string, owner RecoveryOwnerProfile, consume func(string, any) error) (bool, error) {
	switch {
	case strings.HasSuffix(leaf, ".ordinary-execution-intent.json"):
		var v OrdinaryResumeRecoveryExecution
		if e := consume("intent", &v); e != nil {
			return true, e
		}
		if !v.Valid() || leaf != v.Command.Resume.Identity.OperationID+".ordinary-execution-intent.json" || v.Command.Resume.ProfileSHA256 != owner.ProfileSHA256 {
			return true, inventoryFailure("ordinary execution identity")
		}
		h.executions[v.Command.Resume.Identity.OperationID] = v
	case strings.HasSuffix(leaf, ".ordinary-repair-intent.json"):
		var v OrdinaryResumeRecoveryRepairExecution
		if e := consume("intent", &v); e != nil {
			return true, e
		}
		if !v.Valid() || leaf != v.Repair.RepairID+".ordinary-repair-intent.json" || v.Repair.Command.Resume.ProfileSHA256 != owner.ProfileSHA256 {
			return true, inventoryFailure("ordinary repair identity")
		}
		h.repairs[v.Repair.RepairID] = v
	case strings.HasSuffix(leaf, ".ordinary-terminal-intent.json"):
		var v OrdinaryResumeRecoveryCommand
		if e := consume("intent", &v); e != nil {
			return true, e
		}
		if !v.Valid() || leaf != v.Resume.Identity.OperationID+".ordinary-terminal-intent.json" || v.Resume.ProfileSHA256 != owner.ProfileSHA256 {
			return true, inventoryFailure("ordinary terminal fence identity")
		}
		h.fences[v.Resume.Identity.OperationID] = v
	case strings.HasSuffix(leaf, ".ordinary-terminal.json"):
		var v OrdinaryResumeRecoveryResult
		if e := consume("result", &v); e != nil {
			return true, e
		}
		if v.SHA256() == "" || leaf != v.Command.Resume.Identity.OperationID+".ordinary-terminal.json" || v.Command.Resume.ProfileSHA256 != owner.ProfileSHA256 {
			return true, inventoryFailure("ordinary terminal receipt identity")
		}
		h.terminals[v.Command.Resume.Identity.OperationID] = v
	case strings.HasSuffix(leaf, ".ordinary-disposed.json"):
		var v OrdinaryResumeDisposalResult
		if e := consume("result", &v); e != nil {
			return true, e
		}
		if v.SHA256() == "" || leaf != v.Command.Recovery.Command.Resume.Identity.OperationID+".ordinary-disposed.json" {
			return true, inventoryFailure("ordinary disposal receipt identity")
		}
		h.disposed[v.Command.Recovery.Command.Resume.Identity.OperationID] = v
	default:
		return false, nil
	}
	return true, nil
}

// runtimeRemoved reports a failed copy that an accepted disposal removed.
func (h *inventoryOrdinaryHistory) runtimeRemoved(id string) bool {
	_, ok := h.disposed[id]
	return ok
}

// inspectOrdinaryResumes binds every ordinary recovery and disposal record of
// one owner to its claimed command, runtime records, route, retained objects
// and plan. Ownership is bound per checkpoint in bindOwnership.
func (s *recoveryInventorySnapshot) inspectOrdinaryResumes(q RecoveryInventoryRequest, owner RecoveryOwnerProfile, routes map[string]RecoveryFleetRoute, resumes map[string]ResumeCommand, suspends map[string]SuspendCommand, suspended map[string]SuspendResult, prepared map[string]PersistentOwnership, launched map[string]LaunchedOwnership, resumed map[string]ResumeResult, exited map[string]checkpoint.ExitProof, retired *inventoryResumeHistory, h *inventoryOrdinaryHistory) error {
	base := "fleet/" + owner.OwnerOperationID + "/"
	checkpoints := base + "persistent-checkpoints/"
	for _, family := range []struct {
		name string
		need bool
	}{{ordinaryRecoveryFamily, len(h.terminals) > 0}, {ordinaryDisposalFamily, len(h.disposed) > 0}, {ordinaryQuarantineFamily, len(h.disposed) > 0}} {
		directory, exists := s.dirs[base+family.name]
		if exists != family.need {
			return &RecoveryInventoryRefusal{Reason: "unbound_ordinary_resume_directory", Path: base + family.name}
		}
		if exists && (directory.UID != 0 || directory.Mode != 0700 || (directory.GID != 0 && directory.GID != owner.Directory.GID)) {
			return &RecoveryInventoryRefusal{Reason: "ordinary_resume_directory_owner", Path: base + family.name}
		}
	}
	// The failed copy is either retained in place or removed: a quarantined
	// tree is an interrupted disposal.
	quarantine := base + ordinaryQuarantineFamily + "/"
	for name := range s.files {
		if strings.HasPrefix(name, quarantine) {
			return &RecoveryInventoryRefusal{Reason: "ordinary_resume_quarantine_not_empty", Path: name}
		}
	}
	for name := range s.dirs {
		if strings.HasPrefix(name, quarantine) {
			return &RecoveryInventoryRefusal{Reason: "ordinary_resume_quarantine_not_empty", Path: name}
		}
	}
	// Only completed history may occupy the two record families.
	for name := range s.dirs {
		for _, family := range []string{ordinaryRecoveryFamily, ordinaryDisposalFamily} {
			if strings.HasPrefix(name, base+family+"/") {
				return &RecoveryInventoryRefusal{Reason: "incomplete_ordinary_resume_history", Path: name}
			}
		}
	}
	for name := range s.files {
		if prefix := base + ordinaryRecoveryFamily + "/"; strings.HasPrefix(name, prefix) {
			id := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".inventory.json")
			if _, ok := h.terminals[id]; !ok || name != prefix+id+".inventory.json" {
				return &RecoveryInventoryRefusal{Reason: "incomplete_ordinary_resume_history", Path: name}
			}
		}
		if prefix := base + ordinaryDisposalFamily + "/"; strings.HasPrefix(name, prefix) {
			leaf := strings.TrimPrefix(name, prefix)
			id, _, _ := strings.Cut(leaf, ".")
			if _, ok := h.disposed[id]; !ok || (leaf != id+".json" && !ordinaryDisposalExecutionLeaf(leaf, id)) {
				return &RecoveryInventoryRefusal{Reason: "incomplete_ordinary_resume_history", Path: name}
			}
		}
	}
	for id := range h.executions {
		if _, ok := h.terminals[id]; !ok {
			return &RecoveryInventoryRefusal{Reason: "incomplete_ordinary_resume_history", Path: checkpoints + id + ".ordinary-execution-intent.json"}
		}
	}
	for repairID, repair := range h.repairs {
		if _, ok := h.terminals[repair.Repair.Command.Resume.Identity.OperationID]; !ok {
			return &RecoveryInventoryRefusal{Reason: "incomplete_ordinary_resume_history", Path: checkpoints + repairID + ".ordinary-repair-intent.json"}
		}
	}
	for id := range h.fences {
		if _, ok := h.terminals[id]; !ok {
			return &RecoveryInventoryRefusal{Reason: "incomplete_ordinary_resume_history", Path: checkpoints + id + ".ordinary-terminal-intent.json"}
		}
	}
	for id := range h.disposed {
		if _, ok := h.terminals[id]; !ok {
			return inventoryFailure("ordinary disposal without terminal recovery")
		}
	}
	for id, t := range h.terminals {
		if e := s.inspectOrdinaryTerminal(q, owner, id, t, routes, resumes, suspends, suspended, prepared, launched, resumed, exited, retired, h); e != nil {
			return e
		}
	}
	return nil
}

func ordinaryDisposalExecutionLeaf(leaf, id string) bool {
	n, ok := strings.CutPrefix(leaf, id+".execution-")
	if !ok {
		return false
	}
	n, ok = strings.CutSuffix(n, ".json")
	generation, e := strconv.Atoi(n)
	return ok && e == nil && generation >= 0 && generation <= 16 && leaf == ordinaryDisposalExecutionName(id, generation)
}

func (s *recoveryInventorySnapshot) inspectOrdinaryTerminal(q RecoveryInventoryRequest, owner RecoveryOwnerProfile, id string, t OrdinaryResumeRecoveryResult, routes map[string]RecoveryFleetRoute, resumes map[string]ResumeCommand, suspends map[string]SuspendCommand, suspended map[string]SuspendResult, prepared map[string]PersistentOwnership, launched map[string]LaunchedOwnership, resumed map[string]ResumeResult, exited map[string]checkpoint.ExitProof, retired *inventoryResumeHistory, h *inventoryOrdinaryHistory) error {
	base := "fleet/" + owner.OwnerOperationID + "/"
	checkpoints := base + "persistent-checkpoints/"
	c := t.Command
	commandSHA := c.SHA256()
	if fence, ok := h.fences[id]; !ok || fence.SHA256() != commandSHA {
		return inventoryFailure("ordinary terminal fence differs")
	}
	resume, ok := resumes[id]
	if !ok || resume.Version != 1 || resume.SHA256() != c.Resume.SHA256() {
		return inventoryFailure("ordinary terminal resume differs")
	}
	source := resume.Manifest.Source
	if source.DiskOwnerOperationID != owner.OwnerOperationID || source.ProjectID != owner.ProjectID || source.MachineID != owner.MachineID || source.NodeID != q.NodeID || source.NodeGenerationSHA256 != q.OldGeneration.hash() {
		return inventoryFailure("ordinary terminal owner binding")
	}
	parent, ok := suspended[source.SuspendOperationID]
	if !ok || parent.Manifest.SHA256() != resume.ManifestSHA256 || c.ExpectedOwnership.SourceExit == nil || *c.ExpectedOwnership.SourceExit != parent.SourceExit {
		return inventoryFailure("ordinary terminal checkpoint")
	}
	route, ok := routes[id]
	sourceRoute, sourceOK := routes[source.StartOperationID]
	if !ok || !sourceOK || sourceRoute.Owner != owner.OwnerOperationID || route.RestoreManifestSHA256 != "" || !sameFleetEntry(fleetEntry(route), warmResumeRoute(fleetEntry(sourceRoute), resume)) {
		return inventoryFailure("ordinary terminal route")
	}
	// The launched attempt is exactly the one the recovery compared, in the
	// old generation, and it was never acknowledged, exited or succeeded.
	p, pOK := prepared[id]
	l, lOK := launched[id]
	if !pOK || !lOK || snapshotHash(p) != snapshotHash(c.Prepared) || snapshotHash(l) != snapshotHash(c.Launched) || p.BootID != q.OldGeneration.BootID {
		return inventoryFailure("ordinary terminal launch records")
	}
	if _, ok := resumed[id]; ok {
		return inventoryFailure("ordinary terminal resume acknowledged")
	}
	if _, ok := exited[id]; ok {
		return inventoryFailure("ordinary terminal resume exited")
	}
	if _, ok := retired.retired[id]; ok {
		return inventoryFailure("ordinary terminal resume retired")
	}
	for _, successor := range suspends {
		if successor.Source.StartOperationID == id {
			return inventoryFailure("ordinary terminal resume has successor")
		}
	}
	for _, name := range []string{".intent.json", ".started.json", ".stop-intent.json", ".stopped.json"} {
		if s.files[base+"persistent/"+id+name] != nil {
			return inventoryFailure("ordinary terminal resume status")
		}
	}
	if _, alias := routes[c.OperationID]; alias {
		return inventoryFailure("ordinary recovery operation alias")
	}
	acceptingPath, e := s.ordinaryExecutionHistory(base, id, t, routes, h)
	if e != nil {
		return e
	}
	inventoryPath := base + ordinaryRecoveryFamily + "/" + id + ".inventory.json"
	var inventory ordinaryRecoveryInventory
	if e := s.consume(inventoryPath, "intent", owner.OwnerOperationID, &inventory); e != nil {
		return e
	}
	if !ordinaryRecoveryInventoryValid(inventory, t, q.OldGeneration.WorkspaceDevice, owner.RuntimeUID) {
		return inventoryFailure("ordinary recovery inventory binding")
	}
	fence := checkpoints + id + ".ordinary-terminal-intent.json"
	terminal := checkpoints + id + ".ordinary-terminal.json"
	s.edge("command_parent", fence, acceptingPath)
	s.edge("command_parent", inventoryPath, fence)
	s.edge("command_parent", terminal, inventoryPath)
	if acceptingPath != terminal {
		s.edge("command_parent", terminal, acceptingPath)
	}
	disposal, disposed := h.disposed[id]
	if !disposed {
		return s.bindOrdinaryRetainedCopy(base, owner.OwnerOperationID, id, inventory, c, inventoryPath)
	}
	return s.inspectOrdinaryDisposal(q, owner, id, t, disposal, inventory, routes, prepared, terminal, h)
}

// ordinaryExecutionHistory requires the execution records to be the exact
// executor sequence: an optional original execution first, then repair
// generations in strictly increasing sequence and non-decreasing issue time
// (ordinaryRecoveryPriorExecution refuses only a recorded generation issued
// later, never an equal issue time), each with its own preparation session
// and naming its
// recorded predecessor exactly (an undelivered predecessor may be absent, never
// substituted), and the latest record the one that produced the receipt.
func (s *recoveryInventorySnapshot) ordinaryExecutionHistory(base, id string, t OrdinaryResumeRecoveryResult, routes map[string]RecoveryFleetRoute, h *inventoryOrdinaryHistory) (string, error) {
	checkpoints := base + "persistent-checkpoints/"
	commandSHA := t.Command.SHA256()
	resumeIntent := checkpoints + id + ".resume-intent.json"
	original, hasOriginal := h.executions[id]
	if hasOriginal && original.Command.SHA256() != commandSHA {
		return "", inventoryFailure("ordinary execution command differs")
	}
	var chain []OrdinaryResumeRecoveryRepairExecution
	for _, r := range h.repairs {
		if r.Repair.Command.Resume.Identity.OperationID != id {
			continue
		}
		if r.Repair.Command.SHA256() != commandSHA {
			return "", inventoryFailure("ordinary repair command differs")
		}
		if _, alias := routes[r.Repair.RepairID]; alias {
			return "", inventoryFailure("ordinary repair operation alias")
		}
		chain = append(chain, r)
	}
	sort.Slice(chain, func(i, j int) bool { return chain[i].Repair.Sequence < chain[j].Repair.Sequence })
	// Every execution record carries its own fresh preparation session.
	sessions := map[string]bool{}
	if hasOriginal {
		sessions[original.Preparation.SessionID] = true
	}
	for _, r := range chain {
		if sessions[r.Preparation.Preparation.SessionID] {
			return "", inventoryFailure("ordinary execution session reused")
		}
		sessions[r.Preparation.Preparation.SessionID] = true
	}
	originalPath := checkpoints + id + ".ordinary-execution-intent.json"
	if hasOriginal {
		s.edge("command_parent", originalPath, resumeIntent)
	}
	for i, r := range chain {
		path := checkpoints + r.Repair.RepairID + ".ordinary-repair-intent.json"
		if i > 0 && (chain[i-1].Repair.Sequence >= r.Repair.Sequence || chain[i-1].Repair.IssuedAt.After(r.Repair.IssuedAt)) {
			return "", inventoryFailure("ordinary repair order")
		}
		if r.Repair.PriorRepairID == "" {
			if hasOriginal {
				if r.Repair.PriorExecutionSHA256 != original.SHA256() {
					return "", inventoryFailure("ordinary repair prior execution")
				}
				s.edge("command_parent", path, originalPath)
			}
		} else if prior, ok := h.repairs[r.Repair.PriorRepairID]; ok {
			if prior.Repair.Command.SHA256() != commandSHA || prior.Repair.Sequence >= r.Repair.Sequence || prior.SHA256() != r.Repair.PriorExecutionSHA256 {
				return "", inventoryFailure("ordinary repair prior execution")
			}
			s.edge("command_parent", path, checkpoints+prior.Repair.RepairID+".ordinary-repair-intent.json")
		}
		s.edge("command_parent", path, resumeIntent)
	}
	accepting, acceptingPath := original, originalPath
	if len(chain) > 0 {
		last := chain[len(chain)-1]
		accepting, acceptingPath = last.OrdinaryExecution(), checkpoints+last.Repair.RepairID+".ordinary-repair-intent.json"
	} else if !hasOriginal {
		return "", inventoryFailure("ordinary terminal without execution record")
	}
	if !accepting.AcceptsResult(t) {
		return "", inventoryFailure("ordinary terminal not produced by latest execution")
	}
	return acceptingPath, nil
}

// ordinaryRecoveryInventoryValid binds the six pinned objects to the command:
// the failed copy's work and jail directories and writable disks by identity
// and size, and the mapped checkpoint memory/state by content.
func ordinaryRecoveryInventoryValid(v ordinaryRecoveryInventory, t OrdinaryResumeRecoveryResult, device uint64, uid uint32) bool {
	c := t.Command
	p := c.Prepared
	artifacts := c.Resume.Manifest.Artifacts
	if v.Version != 1 || v.CommandSHA256 != c.SHA256() || v.SourceEvidenceSHA256 != t.Preparation.SourceEvidenceSHA256 || snapshotHash(v) != t.Preparation.InventorySHA256 || len(v.Objects) != 6 {
		return false
	}
	want := []struct {
		name     string
		kind     uint32
		identity *ObjectIdentity
		bytes    int64
		sha      string
		perm     uint32
		uid      uint32
	}{
		{"work", unix.S_IFDIR, &p.Work, -1, "", 0, 0},
		{"jail", unix.S_IFDIR, &p.Jail, -1, "", 0, 0},
		{"root.ext4", unix.S_IFREG, &p.RootDisk, p.RootSize, "", 0600, uid},
		{"data.ext4", unix.S_IFREG, &p.DataDisk, p.DataSize, "", 0600, uid},
		{"checkpoint-memory.bin", unix.S_IFREG, nil, artifacts.Memory.Bytes, artifacts.Memory.SHA256, 0444, 0},
		{"checkpoint-state.bin", unix.S_IFREG, nil, artifacts.State.Bytes, artifacts.State.SHA256, 0444, 0},
	}
	inodes := map[uint64]bool{}
	for i, w := range want {
		o := v.Objects[i]
		if o.Name != w.name || o.Mode&unix.S_IFMT != w.kind || o.Device != device || o.Inode == 0 || inodes[o.Inode] || o.NodeDevice != 0 || o.SHA256 != w.sha || o.Mode&06000 != 0 {
			return false
		}
		inodes[o.Inode] = true
		if w.identity != nil && *w.identity != (ObjectIdentity{o.Device, o.Inode}) {
			return false
		}
		if w.kind == unix.S_IFREG && (o.Bytes != w.bytes || o.Mode&07777 != w.perm || o.UID != w.uid) {
			return false
		}
	}
	return true
}

// bindOrdinaryRetainedCopy requires the retained failed copy to be exactly the
// objects the terminal receipt pinned (the executor's own lookup demands the
// same) and registers the mapped checkpoint memory/state as backing.
func (s *recoveryInventorySnapshot) bindOrdinaryRetainedCopy(base, owner, id string, inventory ordinaryRecoveryInventory, c OrdinaryResumeRecoveryCommand, inventoryPath string) error {
	work := base + "persistent-disks/" + id
	jail := work + "/jails/firecracker/" + id + "/root"
	for i, name := range []string{work, jail} {
		st, ok := s.directoryStats[path.Join(s.root, name)]
		if _, named := s.dirs[name]; !ok || !named || retirementStat(inventory.Objects[i].Name, st) != inventory.Objects[i] {
			return &RecoveryInventoryRefusal{Reason: "ordinary_retained_copy_object", Path: name}
		}
	}
	for i, name := range []string{"root.ext4", "data.ext4", "checkpoint-memory.bin", "checkpoint-state.bin"} {
		object := inventory.Objects[i+2]
		f := s.files[jail+"/"+name]
		if f == nil {
			return &RecoveryInventoryRefusal{Reason: "ordinary_retained_copy_object", Path: jail + "/" + name}
		}
		actual := retirementStat(name, f.stat)
		if object.SHA256 != "" {
			actual.SHA256 = f.node.ContentSHA256
		}
		if actual != object {
			return &RecoveryInventoryRefusal{Reason: "ordinary_retained_copy_object", Path: jail + "/" + name}
		}
	}
	artifacts := c.Resume.Manifest.Artifacts
	for name, artifact := range map[string]checkpoint.Artifact{"checkpoint-memory.bin": artifacts.Memory, "checkpoint-state.bin": artifacts.State} {
		if e := s.payload(jail+"/"+name, owner, "backing", artifact, 0, 0444); e != nil {
			return e
		}
		s.edge("command_parent", jail+"/"+name, inventoryPath)
	}
	for _, name := range []string{"root.ext4", "data.ext4"} {
		s.edge("command_parent", jail+"/"+name, inventoryPath)
	}
	return nil
}

// inspectOrdinaryDisposal binds a failed-copy disposal: the receipt to the
// terminal receipt, the plan to the receipt and to the terminal's pinned
// objects, the execution records to their generation history, the preserved
// source and checkpoint objects to the retained root, and the copy's absence.
func (s *recoveryInventorySnapshot) inspectOrdinaryDisposal(q RecoveryInventoryRequest, owner RecoveryOwnerProfile, id string, t OrdinaryResumeRecoveryResult, d OrdinaryResumeDisposalResult, inventory ordinaryRecoveryInventory, routes map[string]RecoveryFleetRoute, prepared map[string]PersistentOwnership, terminal string, h *inventoryOrdinaryHistory) error {
	base := "fleet/" + owner.OwnerOperationID + "/"
	family := base + ordinaryDisposalFamily + "/"
	c := t.Command
	commandSHA := d.Command.SHA256()
	if d.Command.Recovery.SHA256() != t.SHA256() {
		return inventoryFailure("ordinary disposal terminal binding")
	}
	if _, alias := routes[d.Command.OperationID]; alias {
		return inventoryFailure("ordinary disposal operation alias")
	}
	planPath := family + id + ".json"
	var plan ordinaryDisposalPlan
	if e := s.consume(planPath, "intent", owner.OwnerOperationID, &plan); e != nil {
		return e
	}
	if !plan.validFor(d.Command) || snapshotHash(plan) != d.QuarantineSHA256 || !ordinaryDisposalPlanPins(plan, inventory) || !ordinaryDisposalPlanObjects(plan, c, q.OldGeneration.WorkspaceDevice, owner.RuntimeUID) {
		return inventoryFailure("ordinary disposal plan binding")
	}
	if h.cleaned != nil {
		// The completed cleanup removed the preserved source runtimes and
		// checkpoint payload; each must be an object its plan pinned.
		if e := h.cleaned.ordinaryCleanupPreservedBound(plan.Preserved); e != nil {
			return e
		}
	} else {
		preserved, e := s.ordinaryPreservedObjects(base, c, prepared)
		if e != nil {
			return e
		}
		if snapshotHash(preserved) != snapshotHash(plan.Preserved) {
			return inventoryFailure("ordinary disposal preserved objects changed")
		}
	}
	// Execution records follow ordinaryDisposalProgressAt exactly; the latest
	// is the one the receipt names.
	var leaves []string
	for name := range s.files {
		if leaf, ok := strings.CutPrefix(name, family); ok && leaf != id+".json" && strings.HasPrefix(leaf, id+".") {
			leaves = append(leaves, leaf)
		}
	}
	sort.Strings(leaves)
	present, last, generation := false, "", 0
	var lastPath string
	var lastRecord ordinaryDisposalExecutionIntent
	for _, leaf := range leaves {
		var record ordinaryDisposalExecutionIntent
		if e := s.consume(family+leaf, "intent", owner.OwnerOperationID, &record); e != nil {
			return e
		}
		if record.Version != 1 || !record.Execution.Valid() || record.Execution.Command.SHA256() != commandSHA {
			return inventoryFailure("ordinary disposal execution identity")
		}
		repair := record.Execution.Preparation.Repair
		if leaf != ordinaryDisposalExecutionName(id, repair.Generation) || present && repair.Generation <= generation {
			return inventoryFailure("ordinary disposal execution order")
		}
		if !repair.IsZero() {
			if _, alias := routes[repair.OperationID]; alias {
				return inventoryFailure("ordinary disposal repair alias")
			}
		}
		switch {
		case repair.Generation == 0:
			if present || !repair.IsZero() || record.PriorExecutionAbsent {
				return inventoryFailure("ordinary disposal execution history")
			}
		case present:
			if record.PriorExecutionAbsent || repair.PriorExecutionSHA256 != last {
				return inventoryFailure("ordinary disposal execution history")
			}
			s.edge("command_parent", family+leaf, lastPath)
		case !record.PriorExecutionAbsent:
			return inventoryFailure("ordinary disposal execution history")
		}
		s.edge("command_parent", family+leaf, terminal)
		present, last, generation, lastPath, lastRecord = true, record.Execution.SHA256(), repair.Generation, family+leaf, record
	}
	if !present || last != d.ExecutionSHA256 || generation != d.Preparation.Repair.Generation || !lastRecord.Execution.AcceptsResult(d) {
		return inventoryFailure("ordinary disposal not produced by latest execution")
	}
	if e := s.requireResumeQuarantineAbsent(base + "persistent-disks/" + id); e != nil {
		return e
	}
	disposed := base + "persistent-checkpoints/" + id + ".ordinary-disposed.json"
	s.edge("command_parent", planPath, terminal)
	s.edge("command_parent", disposed, planPath)
	s.edge("command_parent", disposed, lastPath)
	return nil
}

// ordinaryDisposalPlanObjects requires every planned object to be on the
// workspace device, owned by root or the runtime user, without setuid/setgid,
// with unique inodes, and the launched executable and PID record to be the
// launch's own.
func ordinaryDisposalPlanObjects(plan ordinaryDisposalPlan, c OrdinaryResumeRecoveryCommand, device uint64, uid uint32) bool {
	id := c.Resume.Identity.OperationID
	jail := filepath.Join("jails", "firecracker", id, "root")
	inodes := map[uint64]bool{}
	executable := false
	for _, o := range plan.Objects {
		if o.Device != device || (o.UID != 0 && o.UID != uid) || o.Mode&06000 != 0 || inodes[o.Inode] {
			return false
		}
		inodes[o.Inode] = true
		switch o.Name {
		case filepath.Join(jail, "firecracker"):
			if c.Launched.Executable != (ObjectIdentity{o.Device, o.Inode}) {
				return false
			}
			executable = true
		case filepath.Join(jail, "firecracker.pid"):
			pid := []byte(strconv.Itoa(c.Launched.Process.PID))
			sum := sha256.Sum256(pid)
			if o.Bytes != int64(len(pid)) || o.SHA256 != hex.EncodeToString(sum[:]) {
				return false
			}
		}
	}
	return executable
}

// ordinaryPreservedObjects reconstructs, from the retained root, the objects
// the disposal executor pins as preserved (pinOrdinaryPreserved): the source
// start and disk owner runtimes and the checkpoint payload. The disposal
// lookup requires the same objects unchanged.
func (s *recoveryInventorySnapshot) ordinaryPreservedObjects(base string, c OrdinaryResumeRecoveryCommand, prepared map[string]PersistentOwnership) ([]resumeRetirementObject, error) {
	var out []resumeRetirementObject
	object := func(name string, expected *ObjectIdentity) error {
		relative := base + name
		var st unix.Stat_t
		if f := s.files[relative]; f != nil {
			st = f.stat
		} else if observed, ok := s.directoryStats[path.Join(s.root, relative)]; ok {
			if _, named := s.dirs[relative]; !named {
				return inventoryFailure("ordinary preserved object")
			}
			st = observed
		} else {
			return &RecoveryInventoryRefusal{Reason: "ordinary_preserved_object_missing", Path: relative}
		}
		if expected != nil && *expected != (ObjectIdentity{uint64(st.Dev), st.Ino}) {
			return &RecoveryInventoryRefusal{Reason: "ordinary_preserved_object", Path: relative}
		}
		out = append(out, retirementStat(name, st))
		return nil
	}
	resume := c.Resume
	seen := map[string]bool{}
	for _, id := range []string{resume.Manifest.Source.StartOperationID, resume.Manifest.Source.DiskOwnerOperationID} {
		if seen[id] {
			continue
		}
		seen[id] = true
		p, ok := prepared[id]
		if !ok || p.BootID != c.Prepared.BootID || p.RuntimeUID != c.Prepared.RuntimeUID || p.RuntimeGID != c.Prepared.RuntimeGID {
			return nil, inventoryFailure("ordinary preserved source")
		}
		work := filepath.Join("persistent-disks", id)
		jail := filepath.Join(work, "jails", "firecracker", id, "root")
		for _, item := range []struct {
			name   string
			object ObjectIdentity
		}{{work, p.Work}, {jail, p.Jail}, {filepath.Join(jail, "root.ext4"), p.RootDisk}, {filepath.Join(jail, "data.ext4"), p.DataDisk}} {
			if e := object(item.name, &item.object); e != nil {
				return nil, e
			}
		}
	}
	artifacts := filepath.Join("checkpoint-artifacts", resume.Manifest.CheckpointID)
	for _, name := range []string{artifacts, filepath.Join(artifacts, "manifest.json"), filepath.Join(artifacts, checkpoint.RootFileName), filepath.Join(artifacts, checkpoint.DataFileName), filepath.Join(artifacts, checkpoint.MemoryFileName), filepath.Join(artifacts, checkpoint.StateFileName)} {
		if e := object(name, nil); e != nil {
			return nil, e
		}
	}
	return out, nil
}

// bindOwnership accepts a checkpoint whose current claimant is an ordinary
// terminal attempt only when its ownership is still exactly the
// resume_claimed ownership the recovery command expected: no runtime, exit,
// retirement or later claimant was recorded.
func (h *inventoryOrdinaryHistory) bindOwnership(base string, m checkpoint.Manifest, o checkpoint.Ownership, s *recoveryInventorySnapshot) (bool, error) {
	if o.Resume == nil {
		return false, nil
	}
	t, ok := h.terminals[o.Resume.OperationID]
	if !ok {
		return false, nil
	}
	if h.bound[o.Resume.OperationID] || t.Command.Resume.Manifest.CheckpointID != m.CheckpointID || t.Command.Resume.ManifestSHA256 != m.SHA256() || checkpoint.OwnershipSHA256(o) == "" || checkpoint.OwnershipSHA256(o) != checkpoint.OwnershipSHA256(t.Command.ExpectedOwnership) {
		return true, inventoryFailure("ordinary terminal ownership differs")
	}
	h.bound[o.Resume.OperationID] = true
	s.edge("command_parent", base+"checkpoint-artifacts/"+m.CheckpointID+".ownership.json", base+"persistent-checkpoints/"+o.Resume.OperationID+".ordinary-terminal.json")
	return true, nil
}

// complete requires every terminal attempt to remain its checkpoint's
// claimant.
func (h *inventoryOrdinaryHistory) complete() error {
	for id := range h.terminals {
		if !h.bound[id] {
			return inventoryFailure("ordinary terminal not bound to checkpoint ownership")
		}
	}
	return nil
}
