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
	// unfinished is the typed refusal of the journal entry, smallest path
	// first, of a resume that did not complete. The pool pass returns it
	// after every other pool rule passed.
	unfinished *RecoveryInventoryRefusal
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
// completed resumes and returns their proofs for the pool pass.
func (s *recoveryInventorySnapshot) inspectCheckpointNetwork(owner RecoveryOwnerProfile, resumes map[string]ResumeCommand, resumed map[string]ResumeResult) (*inventoryCheckpointNetwork, error) {
	base := "fleet/" + owner.OwnerOperationID + "/"
	dir := base + checkpointNetworkFamily
	out := &inventoryCheckpointNetwork{bound: map[string]CheckpointNetworkEvidence{}}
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
	if len(missing) > 0 {
		sort.Strings(missing)
		return nil, refuse(RecoveryRefusalCheckpointNetworkRecord, missing[0])
	}
	return out, nil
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
