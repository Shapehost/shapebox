//go:build linux

package hostruntime

import (
	"encoding/json"
	"sort"
	"strings"

	"github.com/ccycv/agents-cloud/internal/guestprotocol"
)

// The checkpoint-network journal adapter (CKP-06 N2,
// docs/design/reboot-inventory-remaining-families.md §3.2).
//
// A warm resume of a restricted-network checkpoint stages a fresh tenant pool
// claim (SetupForRestorePreferringFreshSlot: the pool's <R>.intent.json and
// <R>.staged.json), then writes checkpoint-network/<R>.request.json
// (prepareCheckpointNetwork), the prepared runtime, the launch, and after the
// guest acknowledged the rebind <R>.ack.json, the pool's
// <R>.activation-intent.json and <R>.active.json (ActivateForRestore) and
// <R>.active.json in the journal (checkpointRebindAndActivate). Only then
// does Resume write persistent-checkpoints/<R>.resumed.json, whose evidence
// carries the journal's active proof. Every journal record is an exclusive
// root-owned 0600 write in a root-owned 0700 directory (checkpointDirectory,
// writeExclusive); nothing ever removes one.
//
// The adapter accepts exactly the journal of a completed warm resume: the
// three records, each the writer's canonical encoding, equal to one another
// as checkpointRebindAndActivate makes them, bound to the resume command and
// its manifest, and the active proof equal to the resumed result's
// Evidence.CheckpointNetwork. The pool pass then accepts that resume's
// stage-shaped set only against the stage the journal names. A journal entry
// of a resume that did not complete (request alone, request and ack, or an
// active record without its resumed result), an empty directory or an empty
// or torn record refuses unfinished_checkpoint_network: the live verifier
// (verifyCheckpointNetworkHistory) treats such a journal as retained
// uncertainty, never as evidence. Anything else refuses
// checkpoint_network_record. Nothing is replayed, repaired or removed.
//
// A resume that did not complete but whose closing receipt the owner's
// adapters bound (CKP-106) is not uncertain: a never-launched retirement
// (resume-retired.json) or a launched resume's ordinary terminal recovery
// (ordinary-terminal.json) names the resume command, and both executors
// prove its pool claim released and the namespace gone first
// (retirementNetworkAbsent; drainRecoveryResources then
// recordNetworkReleased). Its partial journal is bound to that receipt: a
// retired resume never launched, so it has at most the request (written
// before the runtime was prepared, or none if the launch failed earlier); a
// terminal resume launched, so it has the request and any later prefix. The
// pool pass then accepts that resume's stage-shaped set only released, in
// the writer order the journal allows, and against the stage the request
// names (bindClosedRestoreNetwork). A checkpoint abort is pre-claim and
// never stages a claim, so no journal is bound to one. A torn record and an
// empty journal directory stay unfinished_checkpoint_network beside a
// receipt too.

const checkpointNetworkFamily = "checkpoint-network"

// checkpointNetworkRecordMaxBytes bounds one journal record: the bound its
// live reader applies (readJournalFile).
const checkpointNetworkRecordMaxBytes = 65536

// checkpointNetworkPhases are the journal record names, in writer order.
var checkpointNetworkPhases = []string{"request", "ack", "active"}

// inventoryCheckpointNetwork is one owner's journal as the pool pass reads
// it.
type inventoryCheckpointNetwork struct {
	// bound holds, by resume ID, the active proof of a completed warm
	// resume. The pool pass accepts that ID's stage-shaped set only against
	// it, and every bound ID must have one.
	bound map[string]CheckpointNetworkEvidence
	// closed holds, by resume ID, the journal entry (possibly none) of a
	// restricted warm resume that did not complete but was closed by a
	// bound receipt (CKP-106). The pool pass accepts that ID's stage-shaped
	// set only as the receipt's executor leaves it.
	closed map[string]inventoryClosedJournal
	// unfinished is the typed refusal of the journal entry, smallest path
	// first, of a resume that did not complete. The pool pass returns it
	// after every other pool rule passed.
	unfinished *RecoveryInventoryRefusal
}

// inventoryResumeClosure is the bound receipt that closed a resume that did
// not complete (CKP-106).
type inventoryResumeClosure struct {
	// receipt is the closing receipt's path.
	receipt string
	// launched is set for an ordinary terminal recovery (the resume
	// launched) and clear for a never-launched retirement.
	launched bool
}

// inventoryResumeClosures names, by resume ID, the bound receipt that
// closed each of owner's resumes that did not complete: the adapters' bound
// retirements (never launched) and ordinary terminal recoveries (launched).
func inventoryResumeClosures(owner RecoveryOwnerProfile, retired map[string]CheckpointResumeRetirementResult, terminals map[string]OrdinaryResumeRecoveryResult) map[string]inventoryResumeClosure {
	base := "fleet/" + owner.OwnerOperationID + "/persistent-checkpoints/"
	closed := map[string]inventoryResumeClosure{}
	for id := range retired {
		closed[id] = inventoryResumeClosure{receipt: base + id + ".resume-retired.json"}
	}
	for id := range terminals {
		closed[id] = inventoryResumeClosure{receipt: base + id + ".ordinary-terminal.json", launched: true}
	}
	return closed
}

// inventoryClosedJournal is the journal entry of a closed resume.
type inventoryClosedJournal struct {
	inventoryResumeClosure
	// request, ack and active record which journal records exist.
	request, ack, active bool
	// stage is the request's stage, when request is set.
	stage PersistentNetworkStage
}

func checkpointNetworkPath(owner, id, phase string) string {
	return "fleet/" + owner + "/" + checkpointNetworkFamily + "/" + id + "." + phase + ".json"
}

// checkpointNetworkRecord checks one journal record object and decodes it
// into out, which must be the writer's exact encoding. present is false for
// an absent record. An empty or torn record is an exclusive write that never
// finished (writeExclusive): typed unfinished.
func (s *recoveryInventorySnapshot) checkpointNetworkRecord(name string, out any) (bool, error) {
	f := s.files[name]
	if f == nil {
		return false, nil
	}
	if f.used || f.raw == nil || f.node.UID != 0 || f.node.Mode != 0600 || f.node.Size > checkpointNetworkRecordMaxBytes {
		return true, &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointNetworkRecord, Path: name}
	}
	if len(f.raw) == 0 || !json.Valid(f.raw) {
		return true, &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedCheckpointNetwork, Path: name}
	}
	if !nodeHeldDecode(f.raw, out) {
		return true, &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointNetworkRecord, Path: name}
	}
	return true, nil
}

// inspectCheckpointNetwork validates owner's checkpoint-network journal
// against its resume commands and results. It consumes the records of
// completed resumes and returns their proofs for the pool pass, and the
// records of resumes closed by a receipt in closed (CKP-106), keyed by
// resume ID, and returns them for the pool pass.
func (s *recoveryInventorySnapshot) inspectCheckpointNetwork(owner RecoveryOwnerProfile, resumes map[string]ResumeCommand, resumed map[string]ResumeResult, closed map[string]inventoryResumeClosure) (*inventoryCheckpointNetwork, error) {
	base := "fleet/" + owner.OwnerOperationID + "/"
	dir := base + checkpointNetworkFamily
	out := &inventoryCheckpointNetwork{bound: map[string]CheckpointNetworkEvidence{}, closed: map[string]inventoryClosedJournal{}}
	refuse := func(reason, name string) error { return &RecoveryInventoryRefusal{Reason: reason, Path: name} }
	d, present := s.dirs[dir]
	if present && (d.UID != 0 || d.Mode != 0700) {
		return nil, refuse(RecoveryRefusalCheckpointNetworkRecord, dir)
	}
	var nested []string
	for name := range s.dirs {
		if strings.HasPrefix(name, dir+"/") {
			nested = append(nested, name)
		}
	}
	if len(nested) > 0 {
		// The writer makes no subdirectory.
		sort.Strings(nested)
		return nil, refuse(RecoveryRefusalCheckpointNetworkRecord, nested[0])
	}
	var names []string
	for name := range s.files {
		if strings.HasPrefix(name, dir+"/") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	entries := map[string]map[string]string{}
	var ids []string
	for _, name := range names {
		parts := strings.Split(strings.TrimPrefix(name, dir+"/"), ".")
		// The ID is checked as a key of resumes below: every resume ID
		// is an operation ID.
		if len(parts) != 3 || parts[2] != "json" || (parts[1] != "request" && parts[1] != "ack" && parts[1] != "active") {
			return nil, refuse(RecoveryRefusalCheckpointNetworkRecord, name)
		}
		if entries[parts[0]] == nil {
			entries[parts[0]] = map[string]string{}
			ids = append(ids, parts[0])
		}
		entries[parts[0]][parts[1]] = name
	}
	if present && len(names) == 0 {
		// checkpointDirectory made the directory, and the request write
		// never started.
		return nil, refuse(RecoveryRefusalUnfinishedCheckpointNetwork, dir)
	}
	sort.Strings(ids)
	for _, id := range ids {
		phases := entries[id]
		first := ""
		for _, phase := range checkpointNetworkPhases {
			if name, ok := phases[phase]; ok && first == "" {
				first = name
			}
		}
		c, ok := resumes[id]
		if !ok {
			// Only a claimed warm resume writes a journal entry. One of an
			// unrestricted checkpoint (no manifest network) fails the
			// request rule below.
			return nil, refuse(RecoveryRefusalCheckpointNetworkRecord, first)
		}
		requestPath, ackPath, activePath := checkpointNetworkPath(owner.OwnerOperationID, id, "request"), checkpointNetworkPath(owner.OwnerOperationID, id, "ack"), checkpointNetworkPath(owner.OwnerOperationID, id, "active")
		var intent checkpointNetworkIntent
		hasRequest, e := s.checkpointNetworkRecord(requestPath, &intent)
		if e != nil {
			return nil, e
		}
		if !hasRequest {
			// An acknowledgement or proof without its request.
			return nil, refuse(RecoveryRefusalCheckpointNetworkRecord, first)
		}
		if intent.Version != 1 || intent.ManifestSHA256 != c.ManifestSHA256 || !checkpointNetworkRequestValid(c, intent.Stage, intent.Request) {
			return nil, refuse(RecoveryRefusalCheckpointNetworkRecord, requestPath)
		}
		var ack guestprotocol.NetworkRebindResult
		hasAck, e := s.checkpointNetworkRecord(ackPath, &ack)
		if e != nil {
			return nil, e
		}
		if hasAck && (ack.ValidateFor(intent.Request) != nil || ack.Observed.IfIndex != c.Manifest.Network.IfIndex) {
			return nil, refuse(RecoveryRefusalCheckpointNetworkRecord, ackPath)
		}
		var active CheckpointNetworkEvidence
		hasActive, e := s.checkpointNetworkRecord(activePath, &active)
		if e != nil {
			return nil, e
		}
		// A valid proof's request is determined by the command and its
		// stage, and its acknowledgement by the request and the manifest's
		// NIC, so equal stages make the proof's request and
		// acknowledgement equal to the journal's (the live verifier also
		// compares them).
		if hasActive && (!hasAck || !checkpointNetworkProofValid(c, active) || active.Stage != intent.Stage) {
			return nil, refuse(RecoveryRefusalCheckpointNetworkRecord, activePath)
		}
		result, completed := resumed[id]
		if closure, ok := closed[id]; ok && !completed {
			// CKP-106: the resume never completed, and its bound receipt
			// closed it.
			if !closure.launched && hasAck {
				// A retired resume never launched, so no guest
				// acknowledged its request.
				return nil, refuse(RecoveryRefusalCheckpointNetworkRecord, ackPath)
			}
			latest := requestPath
			for name, kind := range map[string]string{requestPath: "intent", ackPath: "result", activePath: "result"} {
				if s.files[name] == nil {
					continue
				}
				if e := s.consume(name, kind, owner.OwnerOperationID, nil); e != nil {
					return nil, e
				}
			}
			s.edge("command_parent", requestPath, base+"persistent-checkpoints/"+id+".resume-intent.json")
			if hasAck {
				s.edge("command_parent", ackPath, requestPath)
				latest = ackPath
			}
			if hasActive {
				s.edge("command_parent", activePath, ackPath)
				latest = activePath
			}
			s.edge("command_parent", closure.receipt, latest)
			out.closed[id] = inventoryClosedJournal{inventoryResumeClosure: closure, request: true, ack: hasAck, active: hasActive, stage: intent.Stage}
			continue
		}
		if !completed {
			// The resume never completed: the journal is retained
			// uncertainty (F12), named at its latest record.
			latest := requestPath
			if hasActive {
				latest = activePath
			} else if hasAck {
				latest = ackPath
			}
			if out.unfinished == nil || latest < out.unfinished.Path {
				out.unfinished = &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedCheckpointNetwork, Path: latest}
			}
			continue
		}
		if !hasActive {
			// Resume writes its result only after the proof.
			missing := ackPath
			if hasAck {
				missing = activePath
			}
			return nil, refuse(RecoveryRefusalCheckpointNetworkRecord, missing)
		}
		if result.Status.Evidence.CheckpointNetwork == nil || *result.Status.Evidence.CheckpointNetwork != active {
			return nil, refuse(RecoveryRefusalCheckpointNetworkRecord, activePath)
		}
		for name, kind := range map[string]string{requestPath: "intent", ackPath: "result", activePath: "result"} {
			if e := s.consume(name, kind, owner.OwnerOperationID, nil); e != nil {
				return nil, e
			}
		}
		s.edge("command_parent", requestPath, base+"persistent-checkpoints/"+id+".resume-intent.json")
		s.edge("command_parent", ackPath, requestPath)
		s.edge("command_parent", activePath, ackPath)
		s.edge("command_parent", base+"persistent-checkpoints/"+id+".resumed.json", activePath)
		out.bound[id] = active
	}
	// A completed restricted warm resume always leaves its whole journal
	// (checkpointNetworkResumeValid holds for its result).
	var missing []string
	for id, c := range resumes {
		if _, completed := resumed[id]; completed && c.Manifest.Network != nil && entries[id] == nil {
			missing = append(missing, checkpointNetworkPath(owner.OwnerOperationID, id, "request"))
		}
	}
	// A closed restricted resume without a journal entry: a retirement
	// whose launch failed before the request (its set, if any, is bound
	// without a stage); a launched resume always wrote its request first.
	for id, closure := range closed {
		c, ok := resumes[id]
		if !ok || c.Manifest.Network == nil || entries[id] != nil {
			continue
		}
		if closure.launched {
			missing = append(missing, checkpointNetworkPath(owner.OwnerOperationID, id, "request"))
			continue
		}
		out.closed[id] = inventoryClosedJournal{inventoryResumeClosure: closure}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, refuse(RecoveryRefusalCheckpointNetworkRecord, missing[0])
	}
	return out, nil
}

// bindClosedRestoreNetwork accepts the stage-shaped pool set of resume id,
// closed by the bound receipt j names (CKP-106), as its executor leaves it:
// released (both executors prove the claim released before their receipt),
// never further than the journal allows (ActivateForRestore follows the
// journal's acknowledgement, and the journal's proof follows the pool's
// active record), staged with the stage the journal's request names, and,
// for a launched resume, bound to its prepared runtime. A retired resume
// never prepared a runtime. The caller has checked the set's shape and its
// route's network mode.
func (s *recoveryInventorySnapshot) bindClosedRestoreNetwork(owner RecoveryOwnerProfile, id string, phases map[string]poolClaim, j inventoryClosedJournal, route RecoveryFleetRoute, prepared map[string]PersistentOwnership) error {
	_, released := phases["released"]
	_, activation := phases["activation-intent"]
	_, active := phases["active"]
	switch {
	case route.Owner != owner.OwnerOperationID || !released:
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalRestoreNetworkRecord, Path: restorePoolPath(id, restorePoolLatest(phases))}
	case activation && !j.ack:
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalRestoreNetworkRecord, Path: restorePoolPath(id, "activation-intent")}
	case j.active && !active:
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointNetworkRecord, Path: checkpointNetworkPath(owner.OwnerOperationID, id, "active")}
	}
	staged := phases["staged"]
	stagedPath := restorePoolPath(id, "staged")
	requestPath := checkpointNetworkPath(owner.OwnerOperationID, id, "request")
	if j.request && (s.files[stagedPath].node.ContentSHA256 != j.stage.ClaimSHA256 || j.stage.Config != persistentPoolAddresses(staged.Slot).PersistentNetworkConfig || j.stage.GatewayMAC != staged.TapMAC) {
		// The journal names another claim than the one this set staged.
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointNetworkRecord, Path: requestPath}
	}
	p, ok := prepared[id]
	if j.launched {
		if !ok || p.NetworkMode != "restricted_ipv4_egress" || p.NetworkClaimSHA256 != s.files[stagedPath].node.ContentSHA256 || staged.Owner != recoveryOwner(p) || staged.CreatedAt.After(p.PreparedAtUTC) {
			return inventoryFailure("network prepared provenance")
		}
	} else if ok {
		return inventoryFailure("network prepared provenance")
	}
	for _, phase := range restorePoolPhases {
		if _, ok := phases[phase]; !ok {
			continue
		}
		name := restorePoolPath(id, phase)
		if err := s.consume(name, "network", owner.OwnerOperationID, nil); err != nil {
			return err
		}
		s.edge("command_parent", name, s.routePath(id))
		if phase != "intent" {
			s.edge("command_parent", name, restorePoolPath(id, "intent"))
		}
	}
	if j.launched {
		s.edge("command_parent", "fleet/"+owner.OwnerOperationID+"/persistent-ownership/"+id+".prepared.json", stagedPath)
	}
	if j.request {
		s.edge("command_parent", requestPath, stagedPath)
	}
	if j.active {
		s.edge("command_parent", checkpointNetworkPath(owner.OwnerOperationID, id, "active"), restorePoolPath(id, "active"))
	}
	// The receipt follows the release it proves.
	s.edge("command_parent", j.receipt, restorePoolPath(id, "released"))
	return nil
}

// bindRestoreNetwork accepts the complete stage-shaped pool set of resume id
// against the proof its journal names (design §3.2 (i)). The caller has
// checked the set's shape, its collision rule and its route.
func (s *recoveryInventorySnapshot) bindRestoreNetwork(owner RecoveryOwnerProfile, id string, phases map[string]poolClaim, complete bool, proof CheckpointNetworkEvidence, route RecoveryFleetRoute, prepared map[string]PersistentOwnership) error {
	requestPath, activePath := checkpointNetworkPath(owner.OwnerOperationID, id, "request"), checkpointNetworkPath(owner.OwnerOperationID, id, "active")
	if !complete || route.Owner != owner.OwnerOperationID {
		// The journal's proof follows ActivateForRestore's active record.
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointNetworkRecord, Path: activePath}
	}
	staged := phases["staged"]
	stagedPath := restorePoolPath(id, "staged")
	// restoreStage derives the stage from the staged claim: its digest,
	// the slot's addresses and the tap MAC as the gateway MAC. The digest
	// alone does not constrain the stage's other fields, so a proof that
	// names this claim with another slot or gateway refuses too.
	if s.files[stagedPath].node.ContentSHA256 != proof.Stage.ClaimSHA256 || proof.Stage.Config != persistentPoolAddresses(staged.Slot).PersistentNetworkConfig || proof.Stage.GatewayMAC != staged.TapMAC {
		// The journal names another claim than the one this set staged.
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointNetworkRecord, Path: requestPath}
	}
	p, ok := prepared[id]
	if !ok || p.NetworkMode != "restricted_ipv4_egress" || p.NetworkClaimSHA256 != s.files[stagedPath].node.ContentSHA256 || staged.Owner != recoveryOwner(p) || staged.CreatedAt.After(p.PreparedAtUTC) {
		return inventoryFailure("network prepared provenance")
	}
	for _, phase := range restorePoolPhases {
		if _, ok := phases[phase]; !ok {
			continue
		}
		name := restorePoolPath(id, phase)
		if err := s.consume(name, "network", owner.OwnerOperationID, nil); err != nil {
			return err
		}
		s.edge("command_parent", name, s.routePath(id))
		if phase != "intent" {
			s.edge("command_parent", name, restorePoolPath(id, "intent"))
		}
	}
	s.edge("command_parent", "fleet/"+owner.OwnerOperationID+"/persistent-ownership/"+id+".prepared.json", stagedPath)
	s.edge("command_parent", requestPath, stagedPath)
	s.edge("command_parent", activePath, restorePoolPath(id, "active"))
	return nil
}
