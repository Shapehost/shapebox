package transitiontest

import (
	"strconv"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// Host qualification evidence and generation observations of the fixture
// transition's target host (its root and qualification-lane generations).
// Each builder panics unless its value passes the CP's validity check (a
// qualification smoke with storage evidence and a qualification generation,
// a provenance record of that smoke, a fresh generation observation), so a
// transport test can send it past the self-consistency check to the record
// lookup behind it (the cross-node authorization matrix, findings register
// SEC-63). None of them was observed on a host.

// QualificationAt is the start time of every qualification builder.
var QualificationAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

// QualificationRoot and QualificationLane are the fixture transition's
// target root and qualification-lane generations.
func QualificationRoot() hostruntime.HostGeneration {
	c, _ := Resume()
	return c.Evidence.Target.Root
}
func QualificationLane() hostruntime.HostGeneration {
	c, _ := Resume()
	return c.Evidence.Target.Qualification
}

// QualificationGeneration is the lane generation digest: the generation a
// node holding QualificationProvenance's acceptance reports.
func QualificationGeneration() string {
	return QualificationLane().SHA256()
}

// QualificationReceipt is a successful, network-enabled Linux qualification
// smoke of challenge on generation g, with storage evidence.
func QualificationReceipt(g hostruntime.HostGeneration, challenge string) hostruntime.Receipt {
	shape := g.EffectiveRuntimeProfile()
	limits := map[string]string{"memory.max": strconv.FormatInt((shape.MemoryMiB+shape.OverheadMiB)<<20, 10), "cpu.max": strconv.FormatInt(shape.VCPUs*100000, 10) + " 100000", "pids.max": strconv.FormatInt(shape.PidsMax, 10)}
	r := hostruntime.Receipt{Version: 2, Scope: "linux_smoke_only", OperationID: challenge, ProfileSHA256: g.ProfileSHA256, HostGeneration: &g, GenerationSHA256: g.SHA256(), StartedAt: QualificationAt.Add(time.Millisecond), CompletedAt: QualificationAt.Add(2 * time.Millisecond), Success: true, Evidence: hostruntime.Evidence{
		Storage:    &hostruntime.StorageEvidence{SourceImagesUnchanged: true, Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true, ReopenedVerified: true, RootImageCloned: true, DataImageCloned: true},
		GuestReady: true, GuestBootID: g.BootID, BlockProbeVerified: true, CleanupVerified: true, VMState: "Running", RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CgroupLimits: limits,
		Network: &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true, PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true, SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true, Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "ipv6_drops": 1}},
	}}
	if !r.ValidQualificationEvidence() {
		panic("invalid qualification receipt")
	}
	return r
}

// QualificationProvenance is the helper's provenance record of the lane's
// qualification smoke of challenge: root and lane generations observed
// around QualificationReceipt(QualificationLane(), challenge).
func QualificationProvenance(challenge string) hostruntime.QualificationProvenance {
	c, _ := Resume()
	target := c.Evidence.Target
	r := QualificationReceipt(target.Qualification, challenge)
	p := hostruntime.QualificationProvenance{Version: 1, Root: target.Root, Lane: target.Qualification, RootCompatibility: target.Compatibility, LaneCompatibility: target.Compatibility, Receipt: r, ReceiptSHA256: generationHash(r), StartedAt: QualificationAt, CompletedAt: r.CompletedAt.Add(time.Millisecond)}
	if !p.Valid() || p.SHA256() == "" {
		panic("invalid qualification provenance")
	}
	return p
}

// GenerationObservation is a fresh read-only observation of generation g.
func GenerationObservation(g hostruntime.HostGeneration) hostruntime.GenerationObservation {
	o := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}
	if !o.Valid() {
		panic("invalid generation observation")
	}
	return o
}
