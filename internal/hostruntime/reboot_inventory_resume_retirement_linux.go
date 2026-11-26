//go:build linux

package hostruntime

import (
	"path"
	"strings"

	"github.com/ccycv/agents-cloud/internal/checkpoint"
	"golang.org/x/sys/unix"
)

// Never-launched resume retirement history. A retired attempt is accepted only
// as the exact closure the executors write:
//
//   - persistent-checkpoints/<resume>.resume-intent.json (the claimed command),
//   - persistent-checkpoints/<resume>.resume-retirement-intent.json,
//   - checkpoint-resume-retirements/<resume>.json (the quarantine plan),
//   - persistent-checkpoints/<resume>.resume-retired.json (the receipt),
//   - the warm alias route fleet/<resume>.json,
//   - the checkpoint ownership naming the receipt in RetiredAttempts, and
//   - either checkpoint-resume-quarantine/<resume> bound object by object to
//     the plan, or (after disposal) its absence with
//     checkpoint-resume-disposals/<resume>.json and
//     persistent-checkpoints/<resume>.resume-disposed.json.
//
// A refused retirement command (CKP-103) leaves only
// checkpoint-resume-retirement-refusals/<retirement>.json, an inert tombstone
// bound to a claimed resume command of the owner and never to a retirement
// intent of the same command.
//
// The attempt must never have launched: no runtime ownership, status, lineage,
// exit or runtime storage may exist for it. Anything partial (an intent
// without its receipt, a disposal intent without its result, a plan without a
// receipt) is refused, because only completed executor history is evidence.
const (
	resumeRetirementFamily = "checkpoint-resume-retirements"
	resumeQuarantineFamily = "checkpoint-resume-quarantine"
	resumeDisposalFamily   = "checkpoint-resume-disposals"
)

type inventoryResumeHistory struct {
	intents  map[string]CheckpointResumeRetirementCommand
	retired  map[string]CheckpointResumeRetirementResult
	disposed map[string]CheckpointResumeDisposalResult
	// bound records each retired receipt named by exactly one checkpoint
	// ownership; claimants records each launched resume named as the current
	// claimant of a version 2 (retry) ownership.
	bound      map[string]bool
	claimants  map[string]bool
	ownerships map[string]checkpoint.Ownership
}

func newInventoryResumeHistory() *inventoryResumeHistory {
	return &inventoryResumeHistory{intents: map[string]CheckpointResumeRetirementCommand{}, retired: map[string]CheckpointResumeRetirementResult{}, disposed: map[string]CheckpointResumeDisposalResult{}, bound: map[string]bool{}, claimants: map[string]bool{}, ownerships: map[string]checkpoint.Ownership{}}
}

// parse classifies one persistent-checkpoints record. It reports false for a
// leaf that is not a resume retirement phase.
func (h *inventoryResumeHistory) parse(leaf string, owner RecoveryOwnerProfile, consume func(string, any) error) (bool, error) {
	switch {
	case strings.HasSuffix(leaf, ".resume-retirement-intent.json"):
		var v CheckpointResumeRetirementCommand
		if e := consume("intent", &v); e != nil {
			return true, e
		}
		if !v.Valid() || leaf != v.Resume.Identity.OperationID+".resume-retirement-intent.json" || v.Resume.ProfileSHA256 != owner.ProfileSHA256 {
			return true, inventoryFailure("resume retirement intent identity")
		}
		h.intents[v.Resume.Identity.OperationID] = v
	case strings.HasSuffix(leaf, ".resume-retired.json"):
		var v CheckpointResumeRetirementResult
		if e := consume("result", &v); e != nil {
			return true, e
		}
		if !v.validSelf() || leaf != v.Command.Resume.Identity.OperationID+".resume-retired.json" || v.Command.Resume.ProfileSHA256 != owner.ProfileSHA256 {
			return true, inventoryFailure("resume retirement receipt identity")
		}
		h.retired[v.Command.Resume.Identity.OperationID] = v
	case strings.HasSuffix(leaf, ".resume-disposed.json"):
		var v CheckpointResumeDisposalResult
		if e := consume("result", &v); e != nil {
			return true, e
		}
		if !v.ValidFor(v.Command) || leaf != v.Command.Retirement.Command.Resume.Identity.OperationID+".resume-disposed.json" {
			return true, inventoryFailure("resume disposal receipt identity")
		}
		h.disposed[v.Command.Retirement.Command.Resume.Identity.OperationID] = v
	default:
		return false, nil
	}
	return true, nil
}

// inspectResumeRetirements binds every retirement and disposal record of one
// owner to its plan, quarantined tree, route and claimed resume command.
// Ownership binding happens per checkpoint in bindOwnership.
func (s *recoveryInventorySnapshot) inspectResumeRetirements(q RecoveryInventoryRequest, owner RecoveryOwnerProfile, routes map[string]RecoveryFleetRoute, resumes map[string]ResumeCommand, suspended map[string]SuspendResult, h *inventoryResumeHistory) error {
	base := "fleet/" + owner.OwnerOperationID + "/"
	checkpoints := base + "persistent-checkpoints/"
	for _, family := range []struct {
		name string
		need bool
	}{{resumeRetirementFamily, len(h.retired) > 0}, {resumeQuarantineFamily, len(h.retired) > 0}, {resumeDisposalFamily, len(h.disposed) > 0}} {
		directory, exists := s.dirs[base+family.name]
		if exists != family.need {
			return &RecoveryInventoryRefusal{Reason: "unbound_resume_retirement_directory", Path: base + family.name}
		}
		if exists && (directory.UID != 0 || directory.GID != 0 || directory.Mode != 0700) {
			return &RecoveryInventoryRefusal{Reason: "resume_retirement_directory_owner", Path: base + family.name}
		}
	}
	// Every plan and disposal intent must belong to a completed receipt.
	for name := range s.files {
		for _, family := range []struct {
			name string
			done func(string) bool
		}{
			{resumeRetirementFamily, func(id string) bool { _, ok := h.retired[id]; return ok }},
			{resumeDisposalFamily, func(id string) bool { _, ok := h.disposed[id]; return ok }},
		} {
			prefix := base + family.name + "/"
			if !strings.HasPrefix(name, prefix) {
				continue
			}
			id := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".json")
			if !operationPattern.MatchString(id) || name != prefix+id+".json" || !family.done(id) {
				return &RecoveryInventoryRefusal{Reason: "incomplete_resume_retirement_history", Path: name}
			}
		}
	}
	if e := s.inspectResumeRetirementRefusals(base, owner, resumes, h); e != nil {
		return e
	}
	for id := range h.intents {
		if _, ok := h.retired[id]; !ok {
			return &RecoveryInventoryRefusal{Reason: "incomplete_resume_retirement_history", Path: checkpoints + id + ".resume-retirement-intent.json"}
		}
	}
	for id, r := range h.retired {
		intent, ok := h.intents[id]
		if !ok || intent.digest() != r.Command.digest() {
			return inventoryFailure("resume retirement intent differs")
		}
		resume, ok := resumes[id]
		if !ok || resume.SHA256() != r.Command.Resume.SHA256() {
			return inventoryFailure("retired resume command differs")
		}
		source := resume.Manifest.Source
		if source.DiskOwnerOperationID != owner.OwnerOperationID || source.ProjectID != owner.ProjectID || source.MachineID != owner.MachineID || source.NodeID != q.NodeID || source.NodeGenerationSHA256 != q.OldGeneration.hash() {
			return inventoryFailure("retired resume owner binding")
		}
		parent, ok := suspended[source.SuspendOperationID]
		if !ok || parent.Manifest.SHA256() != resume.ManifestSHA256 {
			return inventoryFailure("retired resume checkpoint")
		}
		route, ok := routes[id]
		sourceRoute, sourceOK := routes[source.StartOperationID]
		if !ok || !sourceOK || sourceRoute.Owner != owner.OwnerOperationID || !sameFleetEntry(fleetEntry(route), warmResumeRoute(fleetEntry(sourceRoute), resume)) {
			return inventoryFailure("retired resume route")
		}
		if e := s.requireResumeNeverLaunched(base, id); e != nil {
			return e
		}
		planPath := base + resumeRetirementFamily + "/" + id + ".json"
		var plan resumeRetirementPlan
		if e := s.consume(planPath, "intent", owner.OwnerOperationID, &plan); e != nil {
			return e
		}
		if !resumeRetirementPlanValid(plan, q.OldGeneration.WorkspaceDevice, owner.RuntimeUID) || plan.Command.digest() != r.Command.digest() || snapshotHash(plan) != r.QuarantineSHA256 || plan.RetainedDiskMiB != r.RetainedDiskMiB {
			return inventoryFailure("resume retirement plan binding")
		}
		quarantine := base + resumeQuarantineFamily + "/" + id
		disposal, disposed := h.disposed[id]
		if disposed || len(plan.Objects) == 0 {
			if e := s.requireResumeQuarantineAbsent(quarantine); e != nil {
				return e
			}
		} else if e := s.bindResumeQuarantine(quarantine, owner.OwnerOperationID, planPath, plan); e != nil {
			return e
		}
		retired := checkpoints + id + ".resume-retired.json"
		s.edge("command_parent", checkpoints+id+".resume-retirement-intent.json", checkpoints+id+".resume-intent.json")
		s.edge("command_parent", planPath, checkpoints+id+".resume-retirement-intent.json")
		s.edge("command_parent", retired, planPath)
		if !disposed {
			continue
		}
		if disposal.Command.Retirement.SHA256() != r.SHA256() {
			return inventoryFailure("resume disposal retirement binding")
		}
		if _, alias := routes[disposal.Command.OperationID]; alias {
			return inventoryFailure("resume disposal operation alias")
		}
		intentPath := base + resumeDisposalFamily + "/" + id + ".json"
		var disposalIntent resumeDisposalIntent
		if e := s.consume(intentPath, "intent", owner.OwnerOperationID, &disposalIntent); e != nil {
			return e
		}
		if !disposalIntent.validFor(disposal.Command) || disposalIntent.QuarantineSHA256 != snapshotHash(plan) {
			return inventoryFailure("resume disposal intent binding")
		}
		s.edge("command_parent", intentPath, retired)
		s.edge("command_parent", checkpoints+id+".resume-disposed.json", intentPath)
	}
	for id := range h.disposed {
		if _, ok := h.retired[id]; !ok {
			return inventoryFailure("resume disposal without retirement")
		}
	}
	return nil
}

// requireResumeNeverLaunched mirrors the executor's retirementAbsent: no
// runtime ownership, status, shutdown, lineage or checkpoint record other than
// the claimed command and its retirement history, and no runtime storage.
func (s *recoveryInventorySnapshot) requireResumeNeverLaunched(base, id string) error {
	allowed := map[string]bool{}
	for _, suffix := range []string{".resume-intent.json", ".resume-retirement-intent.json", ".resume-retired.json", ".resume-disposed.json"} {
		allowed[base+"persistent-checkpoints/"+id+suffix] = true
	}
	runtime := base + "persistent-disks/" + id
	for name := range s.files {
		if name == runtime || strings.HasPrefix(name, runtime+"/") {
			return &RecoveryInventoryRefusal{Reason: "retired_resume_runtime_storage", Path: name}
		}
		if !strings.HasPrefix(name, base) || allowed[name] {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(name, base), "/")
		if len(parts) != 2 || !strings.HasPrefix(parts[1], id+".") {
			continue
		}
		switch parts[0] {
		case "persistent", "persistent-ownership", "persistent-shutdown", "persistent-lineage", "persistent-checkpoints", "guest-exec":
			return &RecoveryInventoryRefusal{Reason: "retired_resume_launch_record", Path: name}
		}
	}
	for name := range s.dirs {
		if name == runtime || strings.HasPrefix(name, runtime+"/") {
			return &RecoveryInventoryRefusal{Reason: "retired_resume_runtime_storage", Path: name}
		}
	}
	return nil
}

func (s *recoveryInventorySnapshot) requireResumeQuarantineAbsent(prefix string) error {
	for name := range s.files {
		if name == prefix || strings.HasPrefix(name, prefix+"/") {
			return &RecoveryInventoryRefusal{Reason: "unbound_resume_quarantine", Path: name}
		}
	}
	for name := range s.dirs {
		if name == prefix || strings.HasPrefix(name, prefix+"/") {
			return &RecoveryInventoryRefusal{Reason: "unbound_resume_quarantine", Path: name}
		}
	}
	return nil
}

// bindResumeQuarantine requires the quarantined tree to be exactly the plan:
// the same names, inode identities, types, modes, owners, sizes, timestamps
// and content digests. Only the renamed root's ctime may differ, as in the
// executor's own post-rename revalidation.
func (s *recoveryInventorySnapshot) bindResumeQuarantine(root, owner, planPath string, plan resumeRetirementPlan) error {
	planned := map[string]bool{}
	for _, object := range plan.Objects {
		relative := root
		if object.Name != "." {
			relative = root + "/" + object.Name
		}
		planned[relative] = true
		if object.Mode&unix.S_IFMT == unix.S_IFDIR {
			_, named := s.dirs[relative]
			st, observed := s.directoryStats[path.Join(s.root, relative)]
			if !named || !observed || !sameResumeQuarantineObject(object, retirementStat(object.Name, st)) {
				return &RecoveryInventoryRefusal{Reason: "resume_quarantine_object", Path: relative}
			}
			if s.contextDirs == nil {
				s.contextDirs = map[string]bool{}
			}
			// A planned empty directory is accounted for by the plan.
			s.contextDirs[relative] = true
			continue
		}
		f := s.files[relative]
		if f == nil || f.used {
			return &RecoveryInventoryRefusal{Reason: "resume_quarantine_object", Path: relative}
		}
		actual := retirementStat(object.Name, f.stat)
		actual.SHA256 = f.node.ContentSHA256
		if !sameResumeQuarantineObject(object, actual) {
			return &RecoveryInventoryRefusal{Reason: "resume_quarantine_object", Path: relative}
		}
		f.used = true
		f.node.Kind = "quarantine"
		f.node.OwnerOperationID = owner
		s.edge("command_parent", relative, planPath)
	}
	for name := range s.files {
		if (name == root || strings.HasPrefix(name, root+"/")) && !planned[name] {
			return &RecoveryInventoryRefusal{Reason: "unplanned_resume_quarantine_object", Path: name}
		}
	}
	for name := range s.dirs {
		if (name == root || strings.HasPrefix(name, root+"/")) && !planned[name] {
			return &RecoveryInventoryRefusal{Reason: "unplanned_resume_quarantine_object", Path: name}
		}
	}
	return nil
}

func sameResumeQuarantineObject(want, got resumeRetirementObject) bool {
	if want.Name == "." {
		got.CtimeNS = want.CtimeNS
	}
	return got == want
}

// resumeRetirementPlanValid checks the plan's own structure: a bounded
// depth-first inventory rooted at ".", every parent a planned directory before
// its children, only regular files and directories on the workspace device,
// owned by root or the runtime user, and a retained size that is exactly the
// rounded-up sum of the planned regular files.
func resumeRetirementPlanValid(p resumeRetirementPlan, device uint64, uid uint32) bool {
	if p.Version != 1 || !p.Command.Valid() || len(p.Objects) > 128 || p.RetainedDiskMiB < 0 || !checkpointPrelaunchBounded(p) {
		return false
	}
	if len(p.Objects) == 0 {
		return p.RetainedDiskMiB == 0
	}
	kinds := map[string]uint32{}
	inodes := map[uint64]bool{}
	var total int64
	for i, o := range p.Objects {
		kind := o.Mode & unix.S_IFMT
		if (kind != unix.S_IFDIR && kind != unix.S_IFREG) || o.Mode&06000 != 0 || (o.UID != 0 && o.UID != uid) || o.Device != device || o.Inode == 0 || inodes[o.Inode] || o.NodeDevice != 0 {
			return false
		}
		inodes[o.Inode] = true
		if i == 0 {
			if o.Name != "." {
				return false
			}
		} else if o.Name == "." || o.Name == ".." || path.Clean(o.Name) != o.Name || path.IsAbs(o.Name) || strings.HasPrefix(o.Name, "../") || kinds[o.Name] != 0 || kinds[path.Dir(o.Name)] != unix.S_IFDIR {
			return false
		}
		if kind == unix.S_IFREG {
			if !digestPattern.MatchString(o.SHA256) || o.Bytes < 0 || o.Bytes > 16<<30 {
				return false
			}
			total += o.Bytes
			if total > 32<<30 {
				return false
			}
		} else if o.SHA256 != "" {
			return false
		}
		kinds[o.Name] = kind
	}
	return p.RetainedDiskMiB == (total+(1<<20)-1)>>20
}

func sameRetiredAttempts(a, b []checkpoint.UnlaunchedResumeRetirement) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].SHA256() == "" || a[i].SHA256() != b[i].SHA256() {
			return false
		}
	}
	return true
}

// sameRetryOwnership requires a version 2 resume's RetryOwnership to be the
// exact resume_retryable ownership after history, as the resume executor
// requires of the live store (snapshotHash(owner) == snapshotHash(retry)).
// Naming the same retired attempts is insufficient: every other field, such
// as the source exit, must also be the checkpoint's own.
func sameRetryOwnership(retry *checkpoint.Ownership, o checkpoint.Ownership, history []checkpoint.UnlaunchedResumeRetirement) bool {
	if retry == nil || o.SourceExit == nil || !sameRetiredAttempts(retry.RetiredAttempts, history) {
		return false
	}
	exit := *o.SourceExit
	expected := checkpoint.Ownership{Version: 2, CheckpointID: o.CheckpointID, ManifestSHA256: o.ManifestSHA256, Revision: 1 + 2*len(history), Phase: "resume_retryable", SourceExit: &exit, RetiredAttempts: append([]checkpoint.UnlaunchedResumeRetirement(nil), history...)}
	return snapshotHash(*retry) == snapshotHash(expected)
}

// bindOwnership requires every retired attempt named by a checkpoint's
// ownership to be an exact local receipt, in order, each claimed against the
// ownership history that preceded it. A retry claimant must name the full
// current history. The final-disposal phase (retired) is accepted only as the
// ownership of a completed version 2 collection (collected), whose resume
// disposal references inspectCheckpointCollections binds to typed receipts.
func (h *inventoryResumeHistory) bindOwnership(base string, m checkpoint.Manifest, o checkpoint.Ownership, resumes map[string]ResumeCommand, s *recoveryInventorySnapshot, collected bool) error {
	h.ownerships[m.CheckpointID] = o
	if o.Resume != nil {
		claimant, ok := resumes[o.Resume.OperationID]
		if !ok || (o.Version == 2) != (claimant.Version == 2) || (claimant.Version == 2 && !sameRetryOwnership(claimant.RetryOwnership, o, o.RetiredAttempts)) {
			return inventoryFailure("retry claimant history")
		}
		h.claimants[o.Resume.OperationID] = true
	}
	if o.Version != 2 {
		return nil
	}
	if (o.Phase == "retired") != collected {
		return inventoryFailure("retirement after resume disposals without exact collection")
	}
	ownership := base + "checkpoint-artifacts/" + m.CheckpointID + ".ownership.json"
	for i, attempt := range o.RetiredAttempts {
		id := attempt.Resume.OperationID
		r, ok := h.retired[id]
		if !ok || h.bound[id] || r.StoreRetirement().SHA256() != attempt.SHA256() || r.Command.Resume.ManifestSHA256 != m.SHA256() {
			return inventoryFailure("retired attempt without exact receipt")
		}
		expected := r.Command.ExpectedOwnership
		history := o.RetiredAttempts[:i]
		if expected.SourceExit == nil || o.SourceExit == nil || *expected.SourceExit != *o.SourceExit || !sameRetiredAttempts(expected.RetiredAttempts, history) {
			return inventoryFailure("retired attempt ownership history")
		}
		resume := r.Command.Resume
		if (i == 0) != (resume.Version == 1) || (resume.Version == 2 && !sameRetryOwnership(resume.RetryOwnership, o, history)) {
			return inventoryFailure("retired attempt retry history")
		}
		h.bound[id] = true
		s.edge("command_parent", ownership, base+"persistent-checkpoints/"+id+".resume-retired.json")
	}
	return nil
}

// complete requires every retirement receipt to be named by exactly one
// inventoried ownership, and every launched resume of a retry ownership to be
// its current claimant.
func (h *inventoryResumeHistory) complete(resumes map[string]ResumeCommand, resumed map[string]ResumeResult) error {
	for id := range h.retired {
		if !h.bound[id] {
			return inventoryFailure("retired resume not bound to checkpoint ownership")
		}
	}
	for id, command := range resumes {
		if _, retired := h.retired[id]; retired {
			continue
		}
		if command.Version == 2 && !h.claimants[id] {
			return inventoryFailure("unbound retry resume")
		}
		if _, launched := resumed[id]; !launched {
			continue
		}
		if o, ok := h.ownerships[command.Manifest.CheckpointID]; ok && o.Version == 2 && !h.claimants[id] {
			return inventoryFailure("resume superseded by retry history")
		}
	}
	return nil
}

// inspectResumeRetirementRefusals binds every durable retirement refusal of
// one owner. Each is root-owned 0600, named by its retirement operation, a
// valid refusal of a claimed resume command of this owner, and never the
// command of a retirement intent: a refused command was never executed.
func (s *recoveryInventorySnapshot) inspectResumeRetirementRefusals(base string, owner RecoveryOwnerProfile, resumes map[string]ResumeCommand, h *inventoryResumeHistory) error {
	family := base + resumeRetirementRefusalFamily
	if directory, exists := s.dirs[family]; exists && (directory.UID != 0 || directory.GID != 0 || directory.Mode != 0700) {
		return &RecoveryInventoryRefusal{Reason: "resume_retirement_directory_owner", Path: family}
	}
	prefix := family + "/"
	for name := range s.dirs {
		if strings.HasPrefix(name, prefix) {
			return &RecoveryInventoryRefusal{Reason: "unbound_resume_retirement_refusal", Path: name}
		}
	}
	for name := range s.files {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		operation := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".json")
		if !operationPattern.MatchString(operation) || name != prefix+operation+".json" {
			return &RecoveryInventoryRefusal{Reason: "unbound_resume_retirement_refusal", Path: name}
		}
		// A refusal is a durable helper result; the graph's fixed node kinds
		// are a registration contract, so it is registered as one.
		var r CheckpointResumeRetirementRefusal
		if e := s.consume(name, "result", owner.OwnerOperationID, &r); e != nil {
			return e
		}
		if !r.ValidFor(r.Command) || r.Command.OperationID != operation || r.Command.Resume.ProfileSHA256 != owner.ProfileSHA256 || r.Command.Resume.Manifest.Source.DiskOwnerOperationID != owner.OwnerOperationID {
			return inventoryFailure("resume retirement refusal identity")
		}
		attempt := r.Command.Resume.Identity.OperationID
		resume, ok := resumes[attempt]
		if !ok || resume.SHA256() != r.Command.Resume.SHA256() {
			return inventoryFailure("refused resume command differs")
		}
		if intent, ok := h.intents[attempt]; ok && intent.digest() == r.Command.digest() {
			return inventoryFailure("refused resume retirement has an intent")
		}
		s.edge("command_parent", name, base+"persistent-checkpoints/"+attempt+".resume-intent.json")
	}
	return nil
}
