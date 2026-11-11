package hostruntime

// StartedSuccessfully reports complete historical startup proof. It does not
// establish current liveness or authorize a start; a stopped observation can
// retain the same proof after its process and isolation resources are removed.
func (s PersistentStatus) StartedSuccessfully() bool {
	e := s.Evidence
	return bootIDPattern.MatchString(s.GuestBootID) && s.GuestBootID == e.GuestBootID && e.GuestReady && e.BlockProbeVerified && e.VMState == "Running" && e.RuntimeUID != 0 && e.SeccompMode == 2 && e.CgroupVerified && e.NetworkNamespaceVerified && e.ChrootVerified && len(e.CgroupLimits) == 3 && e.CgroupLimits["memory.max"] == "805306368" && e.CgroupLimits["cpu.max"] == "100000 100000" && e.CgroupLimits["pids.max"] == "64" && e.Network == nil && e.Storage == nil
}

// ValidObservation checks the fixed, isolated persistent-runtime evidence
// contract. Freshness, assignment identity, and command binding must additionally
// be checked by the recipient. Cleaned failed startup is a valid terminal
// observation but must never be interpreted as a successful create operation.
func (s PersistentStatus) ValidObservation() bool {
	if s.Version != 1 || s.Scope != "persistent_linux_runtime" || s.NetworkMode != "isolated_no_nic" || !operationPattern.MatchString(s.OperationID) || !digestPattern.MatchString(s.CommandSHA256) || !digestPattern.MatchString(s.ProfileSHA256) || s.StartedAt.IsZero() {
		return false
	}
	switch s.State {
	case "running":
		return s.StoppedAt == nil && !s.Evidence.CleanupVerified && s.StartedSuccessfully()
	case "stopped":
		if s.StoppedAt == nil || !s.StoppedAt.After(s.StartedAt) || !s.Evidence.CleanupVerified {
			return false
		}
		if s.StartedSuccessfully() {
			return true
		}
		e := s.Evidence
		// The manager has not recorded a completed startup. Require entirely absent
		// startup proof so a partial success cannot be silently promoted or discarded.
		return s.GuestBootID == "" && e.GuestBootID == "" && !e.GuestReady && !e.BlockProbeVerified && e.VMState == "" && e.RuntimeUID == 0 && e.SeccompMode == 0 && !e.CgroupVerified && !e.NetworkNamespaceVerified && !e.ChrootVerified && len(e.CgroupLimits) == 0 && e.Network == nil && e.Storage == nil
	default:
		return false
	}
}
