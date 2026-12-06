//go:build linux

package hostruntime

// The restore form of a tenant pool set (CKP-06 N1,
// docs/design/reboot-inventory-remaining-families.md §3.2).
//
// A warm restore with restricted networking does not reuse its source's
// claim. SetupForRestore allocates a fresh one and writes, in order,
// <id>.intent.json (the base claim), <id>.staged.json (the claim with the
// namespace, link and policy identities of the closed stage), then, after the
// guest acknowledged the rebind, <id>.activation-intent.json and
// <id>.active.json, both equal to the staged claim. Close writes
// <id>.released.json equal to the latest claim. The prepared runtime binds the
// staged claim's digest, which equals the active payload because staged and
// active hold the same claim (checkpoint_network_linux.go,
// stagedOwnershipNetworkClaim).
//
// This slice classifies such a set exactly as the live pool reader
// (readPoolRecordBytes) does, binds a complete one to its owner's prepared
// runtime and holds its slot in the pool-wide collision check. The restore
// form needs a provenance: since slice N2 the checkpoint-network journal of
// a completed warm resume binds its set, and since CKP-106 the receipt that
// closed a resume that did not complete binds its released set with its
// partial journal (reboot_inventory_checkpoint_network_linux.go). A restore
// marker (R1)
// binds none, because a snapshot restore or import never stages a claim.
// Every other restore form refuses with a typed reason.

// restorePoolPhases are the record names of a restore pool set, in writer
// order.
var restorePoolPhases = []string{"intent", "staged", "activation-intent", "active", "released"}

// restorePoolSet reports whether phases is a restore pool set: one with a
// staged or activation-intent record, which only SetupForRestore and
// ActivateForRestore write.
func restorePoolSet(phases map[string]poolClaim) bool {
	_, staged := phases["staged"]
	_, activation := phases["activation-intent"]
	return staged || activation
}

// restorePoolShape checks a restore pool set against the writer's rules,
// which readPoolRecordBytes also enforces, and returns whether the set is
// complete (it has its active record). It refuses with the path of the first
// record, in writer order, that breaks a rule.
func restorePoolShape(id string, phases map[string]poolClaim) (bool, error) {
	refuse := func(phase string) error {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalRestoreNetworkRecord, Path: restorePoolPath(id, phase)}
	}
	intent, hasIntent := phases["intent"]
	staged, hasStaged := phases["staged"]
	activation, hasActivation := phases["activation-intent"]
	active, hasActive := phases["active"]
	released, hasReleased := phases["released"]
	switch {
	case !hasIntent:
		return false, refuse(restorePoolLatest(phases))
	case intent != poolBase(intent) || intent.Namespace != "ac-persistent-"+id:
		return false, refuse("intent")
	case !hasStaged:
		return false, refuse("activation-intent")
	case poolBase(staged) != intent || !staged.stageValid():
		return false, refuse("staged")
	case hasActivation && activation != staged:
		return false, refuse("activation-intent")
	case hasActive && (!hasActivation || active != staged):
		return false, refuse("active")
	case hasReleased && released != staged:
		return false, refuse("released")
	}
	return hasActive, nil
}

// restorePoolLatest names the last record of a set in writer order.
func restorePoolLatest(phases map[string]poolClaim) string {
	latest := ""
	for _, phase := range restorePoolPhases {
		if _, ok := phases[phase]; ok {
			latest = phase
		}
	}
	return latest
}

func restorePoolPath(id, phase string) string {
	return "persistent-network/" + id + "." + phase + ".json"
}

// inspectRestoreNetwork classifies one restore pool set for owner. It returns
// an error for a set that is not the writer's and for a set of an unknown or
// unrestricted route. It returns, as pending, the typed refusal of a writer
// state: unfinished for a set without its active record, and unbound for a
// complete set of this owner once it is bound to the prepared runtime. The
// caller refuses a pending refusal only after every other pool rule passed,
// so the reason does not depend on map order. A complete set of another
// owner is classified in that owner's pass (pending nil). slots and links
// are the pool-wide collision sets: an unreleased restore claim holds its
// slot as an ordinary one does. journal is owner's checkpoint-network
// journal.
func (s *recoveryInventorySnapshot) inspectRestoreNetwork(owner RecoveryOwnerProfile, id string, phases map[string]poolClaim, prepared map[string]PersistentOwnership, routes map[string]RecoveryFleetRoute, slots map[int]bool, links map[string]bool, journal *inventoryCheckpointNetwork) (pending *RecoveryInventoryRefusal, err error) {
	complete, err := restorePoolShape(id, phases)
	if err != nil {
		return nil, err
	}
	staged := phases["staged"]
	if _, released := phases["released"]; !released {
		link := "acpo" + id[:10]
		if slots[staged.Slot] || links[link] {
			return nil, inventoryFailure("network allocation collision")
		}
		slots[staged.Slot], links[link] = true, true
	}
	route, ok := routes[id]
	if !ok || route.NetworkMode != "restricted_ipv4_egress" {
		return nil, inventoryFailure("network route missing")
	}
	if proof, ok := journal.bound[id]; ok {
		// The set of a completed warm resume, whose journal names its
		// stage (CKP-06 N2).
		return nil, s.bindRestoreNetwork(owner, id, phases, complete, proof, route, prepared)
	}
	if j, ok := journal.closed[id]; ok {
		// The set of a resume a bound receipt closed (CKP-106).
		return nil, s.bindClosedRestoreNetwork(owner, id, phases, j, route, prepared)
	}
	if _, released := phases["released"]; released && route.Owner != owner.OwnerOperationID {
		// Another owner's released set may be closed by that owner's
		// receipt (CKP-106): it is classified in that owner's pass, which
		// every route owner has.
		return nil, nil
	}
	if !complete {
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedRestoreNetwork, Path: restorePoolPath(id, restorePoolLatest(phases))}, nil
	}
	if route.Owner != owner.OwnerOperationID {
		return nil, nil
	}
	p, ok := prepared[id]
	if !ok || p.NetworkMode != "restricted_ipv4_egress" || p.NetworkClaimSHA256 != s.files[restorePoolPath(id, "staged")].node.ContentSHA256 || staged.Owner != recoveryOwner(p) || staged.CreatedAt.After(p.PreparedAtUTC) {
		return nil, inventoryFailure("network prepared provenance")
	}
	return &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnboundRestoreNetwork, Path: restorePoolPath(id, "active")}, nil
}

// restorePendingFirst orders pending restore refusals: an unfinished set
// before an unbound one, then by path.
func restorePendingFirst(a, b *RecoveryInventoryRefusal) bool {
	if b == nil {
		return true
	}
	if (a.Reason == RecoveryRefusalUnfinishedRestoreNetwork) != (b.Reason == RecoveryRefusalUnfinishedRestoreNetwork) {
		return a.Reason == RecoveryRefusalUnfinishedRestoreNetwork
	}
	return a.Path < b.Path
}
