// Package allowretryfixture builds renewal-smoke receipts whose network
// retried one allow probe (docs/renewal-smoke-probe-retry.md), for tests of
// the strict readers outside hostruntime: the node, the control plane, the
// helper's sidecars and records. Only _test.go files import it.
package allowretryfixture

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// Add gives r's passing network a consistent record of one retried allow
// probe at stage (dns-allow, http-allow or tcp443-allow) that passed on its
// second attempt. The final counters gain every namespace-table counter the
// record names, as the helper's last deny read always holds them.
func Add(r *hostruntime.Receipt, stage string) {
	n := r.Evidence.Network
	baseline, atRetry := map[string]uint64{}, map[string]uint64{}
	for _, key := range hostruntime.AllowProbeRetryCounterKeys() {
		baseline[key], atRetry[key] = 0, 0
		if name, ok := strings.CutPrefix(key, "ns/"); ok {
			if _, present := n.Counters[name]; !present {
				n.Counters[name] = 0
			}
		}
	}
	n.AllowRetry = &hostruntime.AllowProbeRetry{Stage: stage, BackoffMS: 1000, CountersBaseline: baseline, CountersAtRetry: atRetry, Attempts: []hostruntime.AllowProbeAttempt{{ExitCode: 1, DurationMS: 3012}, {DurationMS: 118, Passed: true}}}
}

// Largest gives r the largest consistent record: every counter of both
// tables and of the final read at its maximum value, the widest valid exit
// codes and durations.
func Largest(r *hostruntime.Receipt) {
	Add(r, "tcp443-allow")
	n := r.Evidence.Network
	for key := range n.AllowRetry.CountersBaseline {
		n.AllowRetry.CountersBaseline[key], n.AllowRetry.CountersAtRetry[key] = math.MaxUint64, math.MaxUint64
	}
	for name := range n.Counters {
		n.Counters[name] = math.MaxUint64
	}
	n.AllowRetry.Attempts = []hostruntime.AllowProbeAttempt{{ExitCode: -1, TimedOut: true, DurationMS: 3500}, {DurationMS: 5000, Passed: true}}
}

// Malformed gives r a record that breaks the consistency rule: attempt 1
// passed, so the retry was never needed.
func Malformed(r *hostruntime.Receipt) {
	Add(r, "dns-allow")
	r.Evidence.Network.AllowRetry.Attempts[0] = hostruntime.AllowProbeAttempt{DurationMS: 100, Passed: true}
}

// LargestReceipt is the largest valid renewal receipt this release can
// produce, carrying the largest retry record: a 512-byte kernel string that
// JSON escapes six-fold, a resource envelope, the largest runtime profile
// with complete network limits, an initrd, every counter at its maximum.
// The section 5.2 size claim (T23) is measured on it.
func LargestReceipt() hostruntime.Receipt {
	h := strings.Repeat("a", 64)
	envelope := &hostruntime.ResourceEnvelope{Version: 1, HostTotalBytes: 16 << 30, Fleet: hostruntime.FleetLimits{UIDBase: 200000, GIDBase: 200000, VCPUs: 4, MemoryMiB: 4096, DiskMiB: 4096}, QualificationReserve: &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768}, NodeExecutableSHA256: h, Policy: resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 256 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 2 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 256 << 20, RuntimeBudgetBytes: 8 << 30}}}
	for _, path := range []string{"/", "/system.slice", "/system.slice/agents-cloud-helper.service", "/system.slice/agents-cloud-helper.service/persistent", "/system.slice/agents-cloud-helper.service/smoke", "/system.slice/agents-cloud-helper.service/supervisor", "/system.slice/agents-cloud-node.service"} {
		envelope.Cgroups = append(envelope.Cgroups, hostruntime.ResourceCgroup{Path: path, MemoryMax: "max", MemorySwapMax: "max"})
	}
	envelope.Cgroups[6].MemoryMax, envelope.Cgroups[6].MemorySwapMax = "268435456", "0"
	limits := runtimeprofile.NetworkLimits{EgressKbps: runtimeprofile.MaxBandwidthKbps, IngressKbps: runtimeprofile.MaxBandwidthKbps, EgressPacketsPerSecond: runtimeprofile.MaxPacketsPerSecond, NewConnectionsPerSecond: runtimeprofile.MaxNewConnections, MaxConnections: runtimeprofile.MaxMaxConnections}
	shape := runtimeprofile.Shape{Version: 1, VCPUs: 16, MemoryMiB: 65536, OverheadMiB: 65536, DiskMiB: 1048576, SnapshotMiB: 1048576, PidsMax: 65536, Network: limits}
	g := hostruntime.HostGeneration{Version: 1, BootID: "01234567-89ab-cdef-0123-456789abcdef", MachineIDHash: h, Architecture: "amd64", Kernel: strings.Repeat("<", 512), CPUIdentitySHA256: h, HelperSHA256: h, ProfileSHA256: h, WorkspaceDevice: math.MaxUint64, WorkspaceInode: math.MaxUint64, FilesystemType: math.MaxInt64, CgroupDevice: math.MaxUint64, CgroupInode: math.MaxUint64, RuntimeProfile: &shape, RuntimeProfileSHA256: shape.SHA256(), ResourceEnvelope: envelope, Artifacts: &hostruntime.RuntimeArtifacts{Architecture: "amd64", Helper: h, Firecracker: h, Jailer: h, Kernel: h, RootFS: h, DataDisk: h, Initrd: h}, PreflightPolicySHA256: h}
	raw, _ := json.Marshal(g)
	sum := sha256.Sum256(raw)
	start := time.Date(2026, 11, 24, 10, 12, 45, 930000000, time.UTC)
	cgroup := map[string]string{"memory.max": strconv.FormatInt((shape.MemoryMiB+shape.OverheadMiB)<<20, 10), "cpu.max": strconv.FormatInt(shape.VCPUs*100000, 10) + " 100000", "pids.max": strconv.FormatInt(shape.PidsMax, 10)}
	network := &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"inter_vm_drops": 1}, Limits: &limits}
	r := hostruntime.Receipt{Version: 2, Scope: "linux_smoke_only", OperationID: strings.Repeat("f", 32), ProfileSHA256: h, HostGeneration: &g, GenerationSHA256: hex.EncodeToString(sum[:]), StartedAt: start, CompletedAt: start.Add(119*time.Second + 999999999), Success: true, Evidence: hostruntime.Evidence{NetworkRebind: true, Storage: &hostruntime.StorageEvidence{SourceImagesUnchanged: true, Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true, ReopenedVerified: true, RootImageCloned: true, DataImageCloned: true}, GuestReady: true, GuestBootID: "11234567-89ab-cdef-0123-456789abcdef", BlockProbeVerified: true, CleanupVerified: true, VMState: "Running", RuntimeUID: math.MaxUint32, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: cgroup, Network: network}}
	Largest(&r)
	return r
}
