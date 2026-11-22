//go:build linux

package hostruntime

import (
	"sort"
	"strings"
)

// Closed qualification pool history is nonselected context, not authority.
// A retained prepared record corroborates boot/PID/startticks for the opaque
// owner hash. The receipt separately binds a helper binary digest. Historical
// formats do not prove that PID executed that binary; never invent that link.
func (s *recoveryInventorySnapshot) validateQualificationPool(q RecoveryInventoryRequest, routes map[string]RecoveryFleetRoute) error {
	proofs := map[string][]string{}
	identities := map[string]ProcessIdentity{}
	for name, file := range s.files {
		if !file.used || file.node.Kind != "ownership" || !strings.HasSuffix(name, ".prepared.json") {
			continue
		}
		var prepared PersistentOwnership
		if decode(file.raw, &prepared) != nil || prepared.Validate() != nil || prepared.BootID != q.OldGeneration.BootID {
			return inventoryFailure("qualification helper provenance")
		}
		hash := recoveryOwner(prepared)
		if prior, ok := identities[hash]; ok && prior != prepared.Helper {
			return inventoryFailure("ambiguous qualification helper identity")
		}
		identities[hash] = prepared.Helper
		proofs[hash] = append(proofs[hash], name)
	}
	for _, paths := range proofs {
		sort.Strings(paths)
	}
	for id, receipt := range s.qualificationReceipts {
		prefix := "persistent-network/" + id
		intentFile := s.files[prefix+".intent.json"]
		activeFile := s.files[prefix+".active.json"]
		releaseFile := s.files[prefix+".released.json"]
		// A lone receipt (a history prune's midpoint) may have lost any of its
		// pool records except that the released one goes last.
		retiring := s.qualificationRetiring[id]
		if intentFile == nil && activeFile == nil && releaseFile == nil {
			// A successful restricted-network run must have allocated and released its
			// shared claim. Failed runs can end before network setup starts.
			if q.FleetProfile.RestrictedNetwork && receipt.Success && !retiring {
				return inventoryFailure("successful qualification pool history missing")
			}
			continue
		}
		if !q.FleetProfile.RestrictedNetwork || releaseFile == nil || (!retiring && (intentFile == nil || activeFile == nil)) {
			return inventoryFailure("qualification pool closure missing")
		}
		if _, ok := routes[id]; ok {
			return inventoryFailure("qualification pool tenant identity collision")
		}
		claimFile := activeFile
		if claimFile == nil {
			claimFile = releaseFile
		}
		var claim poolClaim
		if decode(claimFile.raw, &claim) != nil || s.qualificationPoolClaims[id] != claim || claim.Namespace != "ac-qualification-"+id || claim.ID != id || len(proofs[claim.Owner]) == 0 || claim.CreatedAt.Before(receipt.StartedAt) || claim.CreatedAt.After(receipt.CompletedAt) {
			return inventoryFailure("qualification pool provenance missing")
		}
		// The shared parser has validated canonical bytes and every exact phase,
		// including released==active. Never consume a record it did not validate.
		for _, phase := range []string{"intent", "active", "released"} {
			name := prefix + "." + phase + ".json"
			if retiring && s.files[name] == nil {
				continue
			}
			if e := s.consume(name, "qualification-network", "", nil); e != nil {
				return e
			}
			s.edge("command_parent", name, "qualification/operations/"+id+".receipt.json")
			s.edge("command_parent", name, proofs[claim.Owner][0])
			if phase != "intent" && intentFile != nil {
				s.edge("command_parent", name, prefix+".intent.json")
			}
		}
	}
	return nil
}
