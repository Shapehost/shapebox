package hostruntime

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

func TestDamageJournalEnvelope(t *testing.T) {
	if !damageJournalRoom(55<<10, 1<<10) || damageJournalRoom(55<<10, 1025) || damageJournalRoom(0, 0) {
		t.Fatal("command limit")
	}
	shape := runtimeprofile.Shape{Version: 1, VCPUs: 16, MemoryMiB: 65536, OverheadMiB: 65536, DiskMiB: 1048576, SnapshotMiB: 1048576, PidsMax: 65536,
		Network: runtimeprofile.NetworkLimits{EgressKbps: 10000000, IngressKbps: 10000000, EgressPacketsPerSecond: 1000000, NewConnectionsPerSecond: 10000, MaxConnections: 65536}}
	n := &NetworkEvidence{Mode: "restricted_ipv4_egress", Limits: &shape.Network, Counters: map[string]uint64{}, DNS: true, HTTP: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, TCP443: true}
	for _, key := range strings.Fields("private_drops host_drops other_drops ip_spoof_drops mac_spoof_drops ipv6_drops mac_spoof_ipv4_drops inter_vm_drops egress_rate_drops egress_packet_drops conn_rate_drops conn_limit_drops ingress_rate_drops") {
		n.Counters[key] = math.MaxUint64
	}
	id, digest, boot := strings.Repeat("a", 32), strings.Repeat("b", 64), "01234567-89ab-cdef-0123-456789abcdef"
	stamp := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC)
	status := PersistentStatus{Version: 1, Scope: "persistent_linux_runtime", RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), NetworkMode: n.Mode, State: "running", ProfileSHA256: digest, OperationID: id, CommandSHA256: digest, GuestBootID: boot, StartedAt: stamp,
		Evidence: Evidence{GuestBootID: boot, VMState: "Running", RuntimeUID: math.MaxUint32, SeccompMode: 2, Network: n, NetworkRebind: true, GuestReady: true, BlockProbeVerified: true, CgroupVerified: true, ChrootVerified: true, NetworkNamespaceVerified: true, CgroupLimits: runtimeCgroupLimits(shape)}}
	if !status.ValidObservation() {
		t.Fatal("invalid maximum-width startup fixture")
	}
	compat := checkpoint.Compatibility{Architecture: "amd64", HostID: strings.Repeat("<", 128), HostKernel: strings.Repeat("&", 256), FirecrackerVersion: strings.Repeat(">", 128), JailerVersion: strings.Repeat("<", 128), HostBootID: boot, CPUFingerprintSHA256: digest, MicrocodeFingerprintSHA256: digest, DeviceLayoutSHA256: digest}
	runtime := checkpoint.RuntimeIdentity{OperationID: id, CommandSHA256: digest, HostBootID: boot, PID: math.MaxInt, StartTicks: math.MaxUint64, CgroupDevice: math.MaxUint64, CgroupInode: math.MaxUint64}
	result := CheckpointDamageRecoveryResult{Version: 1, Status: status, CurrentCompatibility: compat, Runtime: runtime, CompletedAt: stamp, ProcessStateLost: true}
	claim := damageRecoveryClaim{Version: 1, TargetSHA256: digest, Target: fleetEntry{Version: 1, Owner: id, OperationID: id, CommandSHA256: digest, ProfileSHA256: digest, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), NetworkMode: n.Mode, RuntimeUID: math.MaxUint32, RuntimeGID: math.MaxUint32}}
	size := func(v any) int {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return len(b)
	}
	command := CheckpointPrelaunchMaxBytes - size(compat) - (8 << 10)
	if !damageJournalRoom(command, size(compat)) || size(result)-size(result.Command)+command > CheckpointPrelaunchMaxBytes || size(claim)-size(claim.Command)+command > CheckpointPrelaunchMaxBytes {
		t.Fatal("journal reserve too small")
	}
}
