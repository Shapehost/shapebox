package hostruntime

const RecoveryQualificationLane = "qualification_lane"

// v1 retains its historical direct-root bytes and validation. v2 explicitly
// distinguishes the authenticated qualified lane from the observed fleet base.
func (g RecoveryGraph) baseProfileHash() string {
	if g.Version == 2 {
		return g.FleetProfileSHA256
	}
	return g.OldProfileSHA256
}
func (g RecoveryGraph) validGenerationRole() bool {
	if g.Version == 1 {
		return g.GenerationWorkspaceRole == "" && g.QualifiedGeneration == nil && g.FleetProfileSHA256 == ""
	}
	return g.Version == 2 && g.GenerationWorkspaceRole == RecoveryQualificationLane && g.OldProfileSHA256 == "" && g.QualifiedGeneration != nil && len(g.QualificationDirectories) == 3 && qualifiedLaneBinding(g.FleetProfile, *g.QualifiedGeneration, g.QualificationDirectories[0])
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
	return r.GenerationWorkspaceRole == g.GenerationWorkspaceRole && g.QualifiedGeneration != nil && g.QualifiedGeneration.hash() == r.OldGenerationSHA256
}
func (q RecoveryInventoryRequest) qualifiedLane() bool {
	return q.Version == 2 && q.GenerationWorkspaceRole == RecoveryQualificationLane
}
func (q RecoveryInventoryRequest) validGenerationRole() bool {
	return q.qualifiedLane() || ((q.Version == 0 || q.Version == 1) && (q.GenerationWorkspaceRole == "" || q.GenerationWorkspaceRole == "fleet_base"))
}
