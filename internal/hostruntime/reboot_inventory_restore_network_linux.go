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
// runtime and holds its slot in the pool-wide collision check. It does not
// accept one: the restore form needs a provenance (the checkpoint-network
// journal of a completed warm resume, slice N2, or a restore marker, slice
// R1), and neither adapter exists yet. So every restore form refuses with a
// typed reason, and the inventory stays as closed as before.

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
		return false, refuse(restorePoolLatest(id, phases))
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
func restorePoolLatest(id string, phases map[string]poolClaim) string {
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
// a refusal for a set that is not the writer's, a set of an unknown or
// unrestricted route and an unfinished set, and it reports a complete set of
// this owner, once bound to the prepared runtime, as unbound (the caller
// refuses it after every other pool rule passed). A set of another owner is
// classified in that owner's pass. slots and links are the pool-wide
// collision sets: an unreleased restore claim holds its slot as an ordinary
// one does.
func (s *recoveryInventorySnapshot) inspectRestoreNetwork(owner RecoveryOwnerProfile, id string, phases map[string]poolClaim, prepared map[string]PersistentOwnership, routes map[string]RecoveryFleetRoute, slots map[int]bool, links map[string]bool) (unbound bool, err error) {
	complete, err := restorePoolShape(id, phases)
	if err != nil {
		return false, err
	}
	staged := phases["staged"]
	if _, released := phases["released"]; !released {
		link := "acpo" + id[:10]
		if slots[staged.Slot] || links[link] {
			return false, inventoryFailure("network allocation collision")
		}
		slots[staged.Slot], links[link] = true, true
	}
	route, ok := routes[id]
	if !ok || route.NetworkMode != "restricted_ipv4_egress" {
		return false, inventoryFailure("network route missing")
	}
	if !complete {
		return false, &RecoveryInventoryRefusal{Reason: RecoveryRefusalUnfinishedRestoreNetwork, Path: restorePoolPath(id, restorePoolLatest(id, phases))}
	}
	if route.Owner != owner.OwnerOperationID {
		return false, nil
	}
	p, ok := prepared[id]
	if !ok || p.NetworkMode != "restricted_ipv4_egress" || p.NetworkClaimSHA256 != s.files[restorePoolPath(id, "staged")].node.ContentSHA256 || staged.Owner != recoveryOwner(p) || staged.CreatedAt.After(p.PreparedAtUTC) {
		return false, inventoryFailure("network prepared provenance")
	}
	return true, nil
}
