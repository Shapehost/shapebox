package hostruntime

// StartedSuccessfully reports complete historical startup proof. It does not
// establish current liveness or authorize a start; a stopped observation can
// retain the same proof after its process and isolation resources are removed.
func (s PersistentStatus) StartedSuccessfully() bool {
	if !validRuntimeProfile(s.RuntimeProfile, s.RuntimeProfileSHA256) {
		return false
	}
	e := s.Evidence
	limits := runtimeCgroupLimits(effectiveRuntimeProfile(s.RuntimeProfile))
	return bootIDPattern.MatchString(s.GuestBootID) && s.GuestBootID == e.GuestBootID && e.GuestReady && e.BlockProbeVerified && e.VMState == "Running" && e.RuntimeUID != 0 && e.SeccompMode == 2 && e.CgroupVerified && e.NetworkNamespaceVerified && e.ChrootVerified && len(e.CgroupLimits) == 3 && e.CgroupLimits["memory.max"] == limits["memory.max"] && e.CgroupLimits["cpu.max"] == limits["cpu.max"] && e.CgroupLimits["pids.max"] == limits["pids.max"] && ((s.NetworkMode == "isolated_no_nic" && e.Network == nil) || (s.NetworkMode == "restricted_ipv4_egress" && persistentNetworkPassed(e.Network) && e.Network.recordedLimitsMatch(effectiveRuntimeProfile(s.RuntimeProfile)))) && e.Storage == nil
}

// ValidObservation checks the fixed, isolated persistent-runtime evidence
// contract. Freshness, assignment identity, and command binding must additionally
// be checked by the recipient. Cleaned failed startup is a valid terminal
// observation but must never be interpreted as a successful create operation.
func (s PersistentStatus) ValidObservation() bool {
	if !validRuntimeProfile(s.RuntimeProfile, s.RuntimeProfileSHA256) || s.Version != 1 || s.Scope != "persistent_linux_runtime" || (s.NetworkMode != "isolated_no_nic" && s.NetworkMode != "restricted_ipv4_egress") || !operationPattern.MatchString(s.OperationID) || !digestPattern.MatchString(s.CommandSHA256) || !digestPattern.MatchString(s.ProfileSHA256) || s.StartedAt.IsZero() {
		return false
	}
	if s.Shutdown != nil && (s.State != "stopped" || !s.Shutdown.validFor(s)) {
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

// Persistent networking additionally proves inter-slot isolation and IPv4 MAC
// enforcement; unsolicited IPv6 traffic cannot satisfy the MAC probe.
// Sessions and checkpoint resume never retry an allow probe, so their
// evidence refuses a retry record.
func persistentNetworkPassed(n *NetworkEvidence) bool {
	return qualificationNetworkPassed(n) && n.AllowRetry == nil
}

// qualificationNetworkPassed is the pool network proof of the qualification
// lane's smoke, whose network alone may carry a consistent retry record.
func qualificationNetworkPassed(n *NetworkEvidence) bool {
	return n.Passed() && n.Counters["inter_vm_drops"] > 0 && n.Counters["mac_spoof_ipv4_drops"] > 0
}
