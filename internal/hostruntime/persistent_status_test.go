package hostruntime

import (
	"strings"
	"testing"
	"time"
)

func observationFixture() PersistentStatus {
	boot := "01234567-89ab-cdef-0123-456789abcdef"
	return PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", NetworkMode: "isolated_no_nic", OperationID: strings.Repeat("a", 32), CommandSHA256: strings.Repeat("b", 64), ProfileSHA256: strings.Repeat("c", 64), State: "running", GuestBootID: boot, StartedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Evidence: Evidence{GuestReady: true, BlockProbeVerified: true, VMState: "Running", GuestBootID: boot, RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: map[string]string{"memory.max": "805306368", "cpu.max": "100000 100000", "pids.max": "64"}}}
}
func stoppedObservation(s PersistentStatus) PersistentStatus {
	s.State = "stopped"
	ended := s.StartedAt.Add(time.Minute)
	s.StoppedAt = &ended
	s.Evidence.CleanupVerified = true
	return s
}
func TestPersistentObservationSuccessAndFailedStartup(t *testing.T) {
	running := observationFixture()
	if !running.ValidObservation() || !running.StartedSuccessfully() {
		t.Fatal("valid running rejected")
	}
	stopped := stoppedObservation(running)
	if !stopped.ValidObservation() || !stopped.StartedSuccessfully() {
		t.Fatal("historical successful stop rejected")
	}
	failed := stopped
	failed.GuestBootID = ""
	failed.Evidence = Evidence{CleanupVerified: true}
	if !failed.ValidObservation() || failed.StartedSuccessfully() {
		t.Fatal("cleaned failed startup misclassified")
	}
	failed.State = "running"
	failed.StoppedAt = nil
	failed.Evidence.CleanupVerified = false
	if failed.ValidObservation() {
		t.Fatal("empty startup promoted to running")
	}
}
func TestPersistentObservationRejectsMalformedAndPartialProof(t *testing.T) {
	mutations := map[string]func(*PersistentStatus){
		"version": func(s *PersistentStatus) { s.Version = 2 }, "scope": func(s *PersistentStatus) { s.Scope = "linux_smoke_only" }, "network": func(s *PersistentStatus) { s.NetworkMode = "restricted_ipv4_egress" }, "operation": func(s *PersistentStatus) { s.OperationID = "../foreign" }, "command": func(s *PersistentStatus) { s.CommandSHA256 = "" }, "profile": func(s *PersistentStatus) { s.ProfileSHA256 = "" }, "zero start": func(s *PersistentStatus) { s.StartedAt = time.Time{} }, "state": func(s *PersistentStatus) { s.State = "starting" }, "boot mismatch": func(s *PersistentStatus) { s.Evidence.GuestBootID = "" }, "boot invalid": func(s *PersistentStatus) { s.GuestBootID = "bad"; s.Evidence.GuestBootID = "bad" }, "not ready": func(s *PersistentStatus) { s.Evidence.GuestReady = false }, "block": func(s *PersistentStatus) { s.Evidence.BlockProbeVerified = false }, "vm": func(s *PersistentStatus) { s.Evidence.VMState = "Paused" }, "root": func(s *PersistentStatus) { s.Evidence.RuntimeUID = 0 }, "seccomp": func(s *PersistentStatus) { s.Evidence.SeccompMode = 0 }, "cgroup": func(s *PersistentStatus) { s.Evidence.CgroupVerified = false }, "netns": func(s *PersistentStatus) { s.Evidence.NetworkNamespaceVerified = false }, "chroot": func(s *PersistentStatus) { s.Evidence.ChrootVerified = false }, "memory": func(s *PersistentStatus) { s.Evidence.CgroupLimits["memory.max"] = "max" }, "cpu": func(s *PersistentStatus) { s.Evidence.CgroupLimits["cpu.max"] = "200000 100000" }, "pids": func(s *PersistentStatus) { delete(s.Evidence.CgroupLimits, "pids.max") }, "extra limit": func(s *PersistentStatus) { s.Evidence.CgroupLimits["other"] = "1" }, "unexpected network": func(s *PersistentStatus) { s.Evidence.Network = &NetworkEvidence{} }, "unexpected storage": func(s *PersistentStatus) { s.Evidence.Storage = &StorageEvidence{} },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			s := observationFixture()
			mutate(&s)
			if s.ValidObservation() {
				t.Fatal("malformed running accepted")
			}
			if name != "state" {
				s = stoppedObservation(s)
				if s.ValidObservation() {
					t.Fatal("partial stopped proof accepted")
				}
			}
		})
	}
	for _, reason := range []string{"no timestamp", "equal timestamp", "before timestamp", "no cleanup", "running cleanup", "running stop"} {
		t.Run(reason, func(t *testing.T) {
			s := stoppedObservation(observationFixture())
			switch reason {
			case "no timestamp":
				s.StoppedAt = nil
			case "equal timestamp":
				v := s.StartedAt
				s.StoppedAt = &v
			case "before timestamp":
				v := s.StartedAt.Add(-time.Second)
				s.StoppedAt = &v
			case "no cleanup":
				s.Evidence.CleanupVerified = false
			case "running cleanup":
				s.State = "running"
				s.StoppedAt = nil
			case "running stop":
				s.State = "running"
				s.Evidence.CleanupVerified = false
			}
			if s.ValidObservation() {
				t.Fatal("invalid terminal relationship accepted")
			}
		})
	}
	failed := stoppedObservation(observationFixture())
	failed.GuestBootID = ""
	failed.Evidence = Evidence{CleanupVerified: true, GuestReady: true}
	if failed.ValidObservation() {
		t.Fatal("partial failed startup accepted")
	}
}

func TestPersistentRestrictedNetworkRequiresCompleteProof(t *testing.T) {
	s := observationFixture()
	s.NetworkMode = "restricted_ipv4_egress"
	if s.ValidObservation() {
		t.Fatal("missing network proof accepted")
	}
	s.Evidence.Network = &NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "mac_spoof_ipv4_drops": 1, "inter_vm_drops": 1, "ipv6_drops": 1}}
	if !s.ValidObservation() || !stoppedObservation(s).ValidObservation() {
		t.Fatal("complete network proof rejected")
	}
	for _, counter := range []string{"mac_spoof_ipv4_drops", "inter_vm_drops"} {
		delete(s.Evidence.Network.Counters, counter)
		if s.ValidObservation() {
			t.Fatal("missing persistent network counter accepted", counter)
		}
		s.Evidence.Network.Counters[counter] = 1
	}
	s.Evidence.Network.SpoofedMACDenied = false
	if s.ValidObservation() {
		t.Fatal("partial network proof accepted")
	}
}
