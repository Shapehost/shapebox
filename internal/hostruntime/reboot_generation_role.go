package hostruntime

import "strings"

const RecoveryQualificationLane = "qualification_lane"

// v1 retains its historical direct-root bytes and validation. v2 explicitly
// distinguishes the authenticated qualified lane from the observed fleet base.
func (g RecoveryGraph) baseProfileHash() string {
	if g.Version == 2 || g.Version == RebootRegistrationVersion3 {
		return g.FleetProfileSHA256
	}
	return g.OldProfileSHA256
}
func (g RecoveryGraph) validGenerationRole() bool {
	if g.Version == RebootRegistrationVersion3 {
		// Version 3 keeps the qualification-lane role and binds the whole
		// old-boot lane generation set instead of one generation.
		return g.GenerationWorkspaceRole == RecoveryQualificationLane && g.OldProfileSHA256 == "" && g.QualifiedGeneration == nil && len(g.QualificationDirectories) == 3 && rebootGraphGenerationSetRefusal(g.FleetProfile, g.QualifiedGenerations, g.QualificationDirectories[0]) == ""
	}
	if g.QualifiedGenerations != nil {
		return false
	}
	if g.Version == 1 {
		return g.GenerationWorkspaceRole == "" && g.QualifiedGeneration == nil && g.FleetProfileSHA256 == ""
	}
	return g.Version == 2 && g.GenerationWorkspaceRole == RecoveryQualificationLane && g.OldProfileSHA256 == "" && g.QualifiedGeneration != nil && len(g.QualificationDirectories) == 3 && g.registeredLaneBinding()
}

// The graph uses the registration boot's device. The generation remains
// in the old boot. wellFormed verifies the two UUIDs and the registration
// device, and boundTo binds this graph to that root.
func (g RecoveryGraph) registeredLaneBinding() bool {
	d := g.QualificationDirectories[0]
	if g.QualifiedGeneration.WorkspaceFilesystemUUID != "" && d.Identity.Device == g.FleetDirectory.Identity.Device {
		d.Identity.Device = g.QualifiedGeneration.WorkspaceDevice
	}
	return qualifiedLaneBinding(g.FleetProfile, *g.QualifiedGeneration, d)
}
func qualifiedLaneBinding(base Profile, generation HostGeneration, directory RecoveryRootComponent) bool {
	lane := qualificationLaneProfile(base)
	if !rebootProfileValid(base) || !rebootGenerationValid(generation) || !directory.valid() || directory.Path != lane.Workspace || directory.Mode != 0700 || directory.Identity != (ObjectIdentity{generation.WorkspaceDevice, generation.WorkspaceInode}) || profileHash(lane) != generation.ProfileSHA256 || !sameRuntimeProfile(base.RuntimeProfile, generation.RuntimeProfile) || base.RuntimeProfileSHA256 != generation.RuntimeProfileSHA256 {
		return false
	}
	a := generation.Artifacts
	if !a.Valid() || a.Helper != generation.HelperSHA256 || a.Architecture != generation.Architecture || a.Firecracker != base.Firecracker.SHA256 || a.Jailer != base.Jailer.SHA256 || a.Kernel != base.Kernel.SHA256 || a.RootFS != base.RootFS.SHA256 || a.DataDisk != base.DataDisk.SHA256 {
		return false
	}
	initrd := ""
	if base.Initrd != nil {
		initrd = base.Initrd.SHA256
	}
	return a.Initrd == initrd
}
func (r RecoveryRootRegistration) generationGraphMatches(g RecoveryGraph) bool {
	if r.Version != g.Version {
		return false
	}
	if r.Version == 1 {
		return g.OldProfileSHA256 == r.OldGeneration.ProfileSHA256
	}
	if r.Version == RebootRegistrationVersion3 {
		set := RebootGenerationSetSHA256(g.QualifiedGenerations)
		return r.GenerationWorkspaceRole == g.GenerationWorkspaceRole && set != "" && set == r.OldGenerationsSHA256
	}
	return r.GenerationWorkspaceRole == g.GenerationWorkspaceRole && g.QualifiedGeneration != nil && g.QualifiedGeneration.hash() == r.OldGenerationSHA256
}
func (q RecoveryInventoryRequest) qualifiedLane() bool {
	return q.Version == 2 && q.GenerationWorkspaceRole == RecoveryQualificationLane
}
func (q RecoveryInventoryRequest) validGenerationRole() bool {
	if q.OldGenerations != nil || q.UndeliveredTransitions != nil {
		return false
	}
	return q.qualifiedLane() || ((q.Version == 0 || q.Version == 1) && (q.GenerationWorkspaceRole == "" || q.GenerationWorkspaceRole == "fleet_base"))
}

// undeliveredClaimsBound: only a version 3 graph carries undelivered claims.
// Each claim names a graph owner, at most one per owner (it is that owner's
// last incarnation, design §4.3 rule 5), is never a routed operation, and no
// graph node path contains its operation id (design §4.5 step 4).
func (g RecoveryGraph) undeliveredClaimsBound(owners map[string]RecoveryOwnerProfile, paths map[string]bool, routeOwners map[string]string) bool {
	if g.Version != RebootRegistrationVersion3 {
		return g.UndeliveredTransitions == nil
	}
	if !rebootUndeliveredClaimsValid(g.UndeliveredTransitions) || len(g.UndeliveredTransitions) > len(owners) {
		return false
	}
	claimed := map[string]bool{}
	for _, u := range g.UndeliveredTransitions {
		if _, ok := owners[u.OwnerOperationID]; !ok || claimed[u.OwnerOperationID] || routeOwners[u.OperationID] != "" {
			return false
		}
		if _, ok := owners[u.OperationID]; ok {
			return false
		}
		claimed[u.OwnerOperationID] = true
		for p := range paths {
			if strings.Contains(p, u.OperationID) {
				return false
			}
		}
	}
	return true
}
