//go:build linux

package hostruntime

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// Simulate status and runtime evidence only. No fixture starts a VM.
func damageStartupFixture(f *PersistentFleet, claim damageRecoveryClaim) CheckpointDamageRecoveryResult {
	c := claim.Command
	m := c.Candidate.Fence.Command.Resume().Manifest
	s := observationFixture()
	s.OperationID = c.Candidate.Identity.OperationID
	s.CommandSHA256 = c.SHA256()
	s.ProfileSHA256 = profileHash(f.ownerProfile(claim.Target))
	s.NetworkMode = m.Source.NetworkMode
	s.GuestBootID = "21234567-89ab-cdef-0123-456789abcdee"
	if s.GuestBootID == m.Source.GuestBootID {
		s.GuestBootID = "31234567-89ab-cdef-0123-456789abcdee"
	}
	s.Evidence.GuestBootID = s.GuestBootID
	s.Evidence.RuntimeUID = claim.Target.RuntimeUID
	s.Evidence.CgroupLimits = runtimeCgroupLimits(m.Resources)
	s.RuntimeProfile = &m.Resources
	s.RuntimeProfileSHA256 = m.Resources.SHA256()
	s.StartedAt = c.Candidate.IssuedAt.Add(time.Second)
	return CheckpointDamageRecoveryResult{Version: 1, Command: c, Status: s, Runtime: checkpointRuntimeFixture(s.OperationID, s.CommandSHA256, m.Compatibility.HostBootID), CurrentCompatibility: m.Compatibility, CompletedAt: s.StartedAt.Add(time.Second), ProcessStateLost: true}
}

func checkDamageStartupResult(t *testing.T, f *PersistentFleet, claim damageRecoveryClaim) {
	c := claim.Command
	good := damageStartupFixture(f, claim)
	raw, err := json.Marshal(good)
	var decoded CheckpointDamageRecoveryResult
	if err != nil || decode(raw, &decoded) != nil || !f.damageResultMatchesClaim(decoded, claim) {
		t.Fatal("startup evidence", err, len(raw))
	}
	changed := c
	changed.MachineCommandSHA256 = strings.Repeat("b", 64)
	if !changed.Valid() || good.ValidFor(changed) || good.ValidFor(CheckpointDamageRecoveryCommand{}) {
		t.Fatal("unbound command")
	}
	for name, mutate := range map[string]func(*CheckpointDamageRecoveryResult){
		"version":          func(r *CheckpointDamageRecoveryResult) { r.Version++ },
		"embedded_command": func(r *CheckpointDamageRecoveryResult) { r.Command = changed },
		"continuity":       func(r *CheckpointDamageRecoveryResult) { r.ProcessStateLost = false },
		"guest_boot": func(r *CheckpointDamageRecoveryResult) {
			r.Status.GuestBootID = c.Candidate.Fence.Command.Resume().Manifest.Source.GuestBootID
			r.Status.Evidence.GuestBootID = r.Status.GuestBootID
		},
		"host_boot": func(r *CheckpointDamageRecoveryResult) {
			r.CurrentCompatibility.HostBootID = "fedcba98-7654-3210-fedc-ba9876543210"
			r.Runtime.HostBootID = r.CurrentCompatibility.HostBootID
		},
		"stopped": func(r *CheckpointDamageRecoveryResult) { r.Status = stoppedObservation(r.Status) },
		"machine_hash": func(r *CheckpointDamageRecoveryResult) {
			r.Status.CommandSHA256 = c.MachineCommandSHA256
			r.Runtime.CommandSHA256 = c.MachineCommandSHA256
		},
		"operation": func(r *CheckpointDamageRecoveryResult) {
			r.Status.OperationID = c.Candidate.Fence.Command.Resume().Identity.OperationID
			r.Runtime.OperationID = r.Status.OperationID
		},
		"missing_shape": func(r *CheckpointDamageRecoveryResult) {
			r.Status.RuntimeProfile = nil
			r.Status.RuntimeProfileSHA256 = ""
		},
		"unreserved_uid": func(r *CheckpointDamageRecoveryResult) { r.Status.Evidence.RuntimeUID = 1 },
		"runtime":        func(r *CheckpointDamageRecoveryResult) { r.Runtime.StartTicks = 0 },
		"warm_network": func(r *CheckpointDamageRecoveryResult) {
			r.Status.Evidence.CheckpointNetwork = &CheckpointNetworkEvidence{}
		},
		"block_probe": func(r *CheckpointDamageRecoveryResult) { r.Status.Evidence.BlockProbeVerified = false },
		"early": func(r *CheckpointDamageRecoveryResult) {
			r.Status.StartedAt = c.Candidate.IssuedAt.Add(-time.Nanosecond)
		},
		"order": func(r *CheckpointDamageRecoveryResult) { r.CompletedAt = r.Status.StartedAt.Add(-time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			bad := good
			mutate(&bad)
			if bad.ValidFor(c) {
				t.Fatal("accepted inconsistent receipt")
			}
		})
	}
	for _, field := range []string{"uid", "profile"} {
		bad := good
		if field == "uid" {
			bad.Status.Evidence.RuntimeUID++
		} else {
			bad.Status.ProfileSHA256 = strings.Repeat("e", 64)
		}
		if !bad.ValidFor(c) || f.damageResultMatchesClaim(bad, claim) {
			t.Fatal("failed local binding", field)
		}
	}
}
