//go:build linux

package hostruntime

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
)

// inspectRetainedNetwork reads only the captured inventory. Live readPool is
// intentionally unsuitable here: it syncs directories and uses current paths.
// Unreleased old-boot claims remain retained uncertainty, never cleanup proof.
func (s *recoveryInventorySnapshot) inspectRetainedNetwork(owner RecoveryOwnerProfile, prepared map[string]PersistentOwnership, routes map[string]RecoveryFleetRoute) error {
	return s.inspectRetainedNetworkJournal(owner, prepared, routes, nil)
}

// inspectRetainedNetworkJournal is inspectRetainedNetwork with owner's
// checkpoint-network journal (CKP-06 N2): a stage-shaped set its journal
// binds is accepted, every bound ID must have one, and an unfinished
// journal entry refuses after every other pool rule passed. A nil journal
// binds nothing. Since CKP-106 a set the journal names as closed by a bound
// receipt is accepted released (bindClosedRestoreNetwork).
func (s *recoveryInventorySnapshot) inspectRetainedNetworkJournal(owner RecoveryOwnerProfile, prepared map[string]PersistentOwnership, routes map[string]RecoveryFleetRoute, journal *inventoryCheckpointNetwork) error {
	if journal == nil {
		journal = &inventoryCheckpointNetwork{}
	}
	const base = "persistent-network"
	if d, ok := s.dirs[base]; ok && (d.UID != 0 || d.GID != s.dirs["fleet"].GID || d.Mode != 0700) {
		return inventoryFailure("network directory identity")
	}
	records := map[string]map[string]poolClaim{}
	for name, file := range s.files {
		if !strings.HasPrefix(name, base+"/") {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(name, base+"/"), ".")
		if len(parts) != 3 || !operationPattern.MatchString(parts[0]) || parts[2] != "json" || !retainedPoolPhase(parts[1]) || file.node.Size > 65536 {
			return inventoryFailure("unsupported retained network phase")
		}
		var claim poolClaim
		if decode(file.raw, &claim) != nil || !claim.valid() || claim.ID != parts[0] || !validPoolNamespace(claim.ID, claim.Namespace) || file.node.UID != 0 || file.node.GID != s.dirs[base].GID || file.node.Mode != 0600 {
			return inventoryFailure("network record identity")
		}
		raw, err := json.Marshal(claim)
		if err != nil || !bytes.Equal(raw, file.raw) {
			return inventoryFailure("network canonical record")
		}
		if records[claim.ID] == nil {
			records[claim.ID] = map[string]poolClaim{}
		}
		records[claim.ID][parts[1]] = claim
		if len(records) > persistentNetworkRecords {
			return inventoryFailure("network record bound")
		}
	}
	tombstones, err := s.tenantNetworkTombstones(owner, routes)
	if err != nil {
		return err
	}
	slots, links := map[int]bool{}, map[string]bool{}
	var pending *RecoveryInventoryRefusal
	for id, phases := range records {
		if restorePoolSet(phases) {
			// A restore's stage-shaped set (CKP-06 N1). It is classified
			// here, accepted when owner's checkpoint-network journal binds
			// it (N2), and otherwise refused below.
			refusal, e := s.inspectRestoreNetwork(owner, id, phases, prepared, routes, slots, links, journal)
			if e != nil {
				return e
			}
			if refusal != nil && restorePendingFirst(refusal, pending) {
				pending = refusal
			}
			continue
		}
		intent, hasIntent := phases["intent"]
		active, hasActive := phases["active"]
		if released, ok := phases["released"]; ok && (!hasIntent || !hasActive) && released.Namespace == "ac-qualification-"+id && s.qualificationRetiring[id] {
			// A qualification history prune's midpoint: it removes the
			// intent and active records before the released one, and only
			// after the receipt became a lone receipt. What is left must be
			// exactly what the full released set holds.
			if (hasIntent && intent != poolBase(released)) || (hasActive && active != released) || released.InnerIfIndex != 0 || released.TapIfIndex != 0 || released.NamespaceDevice != 0 || released.NamespaceInode != 0 || released.TapMAC != "" || released.HostIfIndex < 1 || !digestPattern.MatchString(released.HostPolicySHA256) || !digestPattern.MatchString(released.NamespacePolicySHA256) {
				return inventoryFailure("unsupported or inconsistent network history")
			}
			if _, ok := routes[id]; ok {
				return inventoryFailure("qualification network tenant identity collision")
			}
			if s.qualificationPoolClaims == nil {
				s.qualificationPoolClaims = map[string]poolClaim{}
			}
			s.qualificationPoolClaims[id] = released
			continue
		}
		if released, ok := phases["released"]; ok && released.Namespace == "ac-persistent-"+id {
			// A tenant network prune's set (T1 to T3): the owner's tombstone
			// holds the released record's exact bytes, which every pool
			// record still present must agree with.
			route, ok := routes[id]
			if !ok || route.NetworkMode != "restricted_ipv4_egress" {
				return inventoryFailure("network route missing")
			}
			if tomb := s.files[tenantNetworkTombstonePath(route.Owner, id)]; tomb != nil {
				if !bytes.Equal(tomb.raw, s.files[base+"/"+id+".released.json"].raw) || (hasIntent && intent != poolBase(released)) || (hasActive && active != released) {
					return inventoryFailure("network tombstone differs")
				}
				if !hasIntent || !hasActive {
					if released.InnerIfIndex != 0 || released.TapIfIndex != 0 || released.NamespaceDevice != 0 || released.NamespaceInode != 0 || released.TapMAC != "" || released.HostIfIndex < 1 || !digestPattern.MatchString(released.HostPolicySHA256) || !digestPattern.MatchString(released.NamespacePolicySHA256) {
						return inventoryFailure("unsupported or inconsistent network history")
					}
					if route.Owner != owner.OwnerOperationID {
						continue
					}
					// The prepared binding is the tombstone's (below).
					for phase := range phases {
						name := base + "/" + id + "." + phase + ".json"
						if err := s.consume(name, "network", owner.OwnerOperationID, nil); err != nil {
							return err
						}
						s.edge("command_parent", name, s.routePath(id))
						if phase != "intent" && hasIntent {
							s.edge("command_parent", name, base+"/"+id+".intent.json")
						}
					}
					continue
				}
			}
		}
		if !hasIntent || !hasActive || intent != poolBase(intent) || poolBase(active) != intent || active.InnerIfIndex != 0 || active.TapIfIndex != 0 || active.NamespaceDevice != 0 || active.NamespaceInode != 0 || active.TapMAC != "" || active.HostIfIndex < 1 || !digestPattern.MatchString(active.HostPolicySHA256) || !digestPattern.MatchString(active.NamespacePolicySHA256) {
			return inventoryFailure("unsupported or inconsistent network history")
		}
		if released, ok := phases["released"]; ok {
			if released != active {
				return inventoryFailure("network release changed claim")
			}
		} else {
			link := "acpo" + id[:10]
			if slots[intent.Slot] || links[link] {
				return inventoryFailure("network allocation collision")
			}
			slots[intent.Slot], links[link] = true, true
		}
		if intent.Namespace == "ac-qualification-"+id {
			if s.qualificationPoolClaims == nil {
				s.qualificationPoolClaims = map[string]poolClaim{}
			}
			s.qualificationPoolClaims[id] = active
			if _, ok := phases["released"]; !ok {
				return inventoryFailure("qualification network not released")
			}
			if _, ok := s.qualificationReceipts[id]; !ok {
				return inventoryFailure("qualification network receipt missing")
			}
			if _, ok := routes[id]; ok {
				return inventoryFailure("qualification network tenant identity collision")
			}
			continue
		}
		route, ok := routes[id]
		if !ok || route.NetworkMode != "restricted_ipv4_egress" {
			return inventoryFailure("network route missing")
		}
		if route.Owner != owner.OwnerOperationID {
			continue
		}
		p, ok := prepared[id]
		activeName := base + "/" + id + ".active.json"
		if !ok || p.NetworkMode != "restricted_ipv4_egress" || p.NetworkClaimSHA256 != s.files[activeName].node.ContentSHA256 || active.Owner != recoveryOwner(p) || active.CreatedAt.After(p.PreparedAtUTC) {
			return inventoryFailure("network prepared provenance")
		}
		for phase := range phases {
			name := base + "/" + id + "." + phase + ".json"
			if err := s.consume(name, "network", owner.OwnerOperationID, nil); err != nil {
				return err
			}
			s.edge("command_parent", name, s.routePath(id))
			if phase != "intent" {
				s.edge("command_parent", name, base+"/"+id+".intent.json")
			}
		}
		s.edge("command_parent", "fleet/"+owner.OwnerOperationID+"/persistent-ownership/"+id+".prepared.json", activeName)
	}
	for id, claim := range tombstones {
		name := tenantNetworkTombstonePath(owner.OwnerOperationID, id)
		if phases := records[id]; phases != nil {
			if _, released := phases["released"]; !released {
				return inventoryFailure("network tombstone differs")
			}
		}
		p, ok := prepared[id]
		if !ok || p.NetworkMode != "restricted_ipv4_egress" || p.NetworkClaimSHA256 != s.files[name].node.ContentSHA256 || claim.Owner != recoveryOwner(p) || claim.CreatedAt.After(p.PreparedAtUTC) {
			return inventoryFailure("network prepared provenance")
		}
		if err := s.consume(name, "network", owner.OwnerOperationID, nil); err != nil {
			return err
		}
		// The Route node: a tombstoned (T4) route may be retired
		// (fleet-route-retention.md §5, K8), so the edge names its real path.
		s.edge("command_parent", name, s.routePath(id))
		s.edge("command_parent", "fleet/"+owner.OwnerOperationID+"/persistent-ownership/"+id+".prepared.json", name)
	}
	var unmatched []string
	for id := range journal.bound {
		if !restorePoolSet(records[id]) {
			// A journal entry without its stage-shaped set: the ID's pool
			// set is absent or of another form.
			unmatched = append(unmatched, checkpointNetworkPath(owner.OwnerOperationID, id, "active"))
		}
	}
	for id, j := range journal.closed {
		if j.request && !restorePoolSet(records[id]) {
			// A closed resume's request without its stage-shaped set
			// (CKP-106): the request follows the stage, and no writer
			// removes a restore set.
			unmatched = append(unmatched, checkpointNetworkPath(owner.OwnerOperationID, id, "request"))
		}
	}
	if len(unmatched) > 0 {
		sort.Strings(unmatched)
		return &RecoveryInventoryRefusal{Reason: RecoveryRefusalCheckpointNetworkRecord, Path: unmatched[0]}
	}
	for id, p := range prepared {
		_, tombstoned := tombstones[id]
		if p.NetworkMode == "restricted_ipv4_egress" && records[id] == nil && !tombstoned {
			return inventoryFailure("prepared network claim absent")
		}
		if p.NetworkMode == "isolated_no_nic" && (records[id] != nil || tombstoned) {
			return inventoryFailure("no-NIC runtime has network claim")
		}
	}
	if journal.unfinished != nil {
		return journal.unfinished
	}
	if pending != nil {
		return pending
	}
	return nil
}

// retainedPoolPhase reports whether phase is a record name a pool writer
// leaves: the ordinary intent, active and released records, and a restore's
// staged and activation-intent records (CKP-06 N1).
func retainedPoolPhase(phase string) bool {
	switch phase {
	case "intent", "staged", "activation-intent", "active", "released":
		return true
	}
	return false
}

// tenantNetworkTombstonePath is the inventory path of owner's tombstone for
// allocation id (tenant_network_retention_linux.go).
func tenantNetworkTombstonePath(owner, id string) string {
	return "fleet/" + owner + "/" + tenantNetworkReleasedFamily + "/" + id + ".json"
}

// tenantNetworkTombstones parses owner's tenant network tombstones from the
// captured inventory. Each is a root-owned 0600 canonical pool claim named
// <id>.json in a root-owned 0700 directory, of the active shape (a stage
// shape refuses as unsupported: the prune never tombstones a restore), for a
// restricted route of this owner.
func (s *recoveryInventorySnapshot) tenantNetworkTombstones(owner RecoveryOwnerProfile, routes map[string]RecoveryFleetRoute) (map[string]poolClaim, error) {
	dir := "fleet/" + owner.OwnerOperationID + "/" + tenantNetworkReleasedFamily
	if d, ok := s.dirs[dir]; ok && (d.UID != 0 || d.Mode != 0700) {
		return nil, inventoryFailure("network tombstone directory identity")
	}
	out := map[string]poolClaim{}
	for name, file := range s.files {
		if !strings.HasPrefix(name, dir+"/") {
			continue
		}
		leaf := strings.TrimPrefix(name, dir+"/")
		id := strings.TrimSuffix(leaf, ".json")
		if leaf != id+".json" || !operationPattern.MatchString(id) || file.node.Size > 65536 {
			return nil, inventoryFailure("unsupported retained network phase")
		}
		if file.node.UID != 0 || file.node.Mode != 0600 {
			return nil, inventoryFailure("network record identity")
		}
		var shape poolClaim
		if decode(file.raw, &shape) == nil && (shape.InnerIfIndex != 0 || shape.TapIfIndex != 0 || shape.NamespaceDevice != 0 || shape.NamespaceInode != 0 || shape.TapMAC != "") {
			return nil, inventoryFailure("unsupported retained network phase")
		}
		claim, err := tenantNetworkTombstoneClaim(id, file.raw)
		if err != nil {
			return nil, inventoryFailure("network record identity")
		}
		route, ok := routes[id]
		if !ok || route.NetworkMode != "restricted_ipv4_egress" || route.Owner != owner.OwnerOperationID {
			return nil, inventoryFailure("network route missing")
		}
		out[id] = claim
	}
	return out, nil
}
