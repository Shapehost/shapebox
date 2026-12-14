package nodeteardown

import (
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"golang.org/x/sys/unix"
)

// Bind a disposable historical acceptance to the two actual fixture directories.
// The recorded host, resource and smoke observations are synthetic.
func checkpointReviewQualification(t *testing.T, f *fixture, g hostruntime.HostGeneration, profile hostruntime.Profile, challenge string) (hostruntime.QualificationProvenance, string) {
	t.Helper()
	digest := func(v any) string { return sha(dvJSON(t, v)) }
	const node = fxNodeID
	const provenance = laneWS + "/qualification-provenance"
	for _, dir := range []string{laneDir, laneDir + "/operations", provenance} {
		f.mkdir(dir, 0700, 0, 0)
	}
	var fs unix.Statfs_t
	if err := unix.Statfs(f.host(laneWS), &fs); err != nil {
		t.Fatal(err)
	}
	rootStat := f.stat(laneWS)
	envelope := &hostruntime.ResourceEnvelope{
		Version: 1, NodeExecutableSHA256: g.HelperSHA256, HostTotalBytes: 8 << 30,
		Policy: resourcepolicy.Policy{Version: 1,
			Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 64 << 20, TransferSlots: 1},
			Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 128 << 20, RuntimeBudgetBytes: 3 << 30}},
		Fleet:                hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072},
		QualificationReserve: &hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 768, DiskMiB: 768},
	}
	const helper = "/system.slice/shapebox-helper.service"
	for _, path := range []string{"/", "/system.slice", helper, helper + "/persistent", helper + "/smoke", helper + "/supervisor"} {
		envelope.Cgroups = append(envelope.Cgroups, hostruntime.ResourceCgroup{Path: path, MemoryMax: "max", MemorySwapMax: "max"})
	}
	envelope.Cgroups = append(envelope.Cgroups, hostruntime.ResourceCgroup{Path: "/system.slice/shapebox-node.service", MemoryMax: "67108864", MemorySwapMax: "0"})
	g.WorkspaceDevice, g.WorkspaceInode, g.FilesystemType, g.ResourceEnvelope = uint64(rootStat.Dev), rootStat.Ino, int64(fs.Type), envelope
	g.ProfileSHA256 = digest(profile)
	lane := g
	profile.Workspace += "/qualification"
	profile.PersistentNetworkMode = "restricted_ipv4_egress"
	lane.WorkspaceInode, lane.ProfileSHA256 = f.stat(laneDir).Ino, digest(profile)
	comp := checkpoint.Compatibility{HostID: g.MachineIDHash, HostBootID: g.BootID, HostKernel: g.Kernel, Architecture: g.Architecture,
		CPUFingerprintSHA256: g.CPUIdentitySHA256, MicrocodeFingerprintSHA256: digest("microcode"),
		DeviceLayoutSHA256: digest("layout"), FirecrackerVersion: "fixture", JailerVersion: "fixture"}
	now := time.Now().UTC().Truncate(time.Second)
	receipt := hostruntime.Receipt{Version: 2, Scope: "linux_smoke_only", OperationID: challenge, Success: true,
		StartedAt: now.Add(-time.Minute), CompletedAt: now.Add(-time.Second),
		HostGeneration: &lane, GenerationSHA256: lane.SHA256(), ProfileSHA256: lane.ProfileSHA256,
		Evidence: hostruntime.Evidence{
			GuestBootID: g.BootID, GuestReady: true, BlockProbeVerified: true, VMState: "Running",
			RuntimeUID: 61001, SeccompMode: 2, CgroupVerified: true, NetworkNamespaceVerified: true, ChrootVerified: true, CleanupVerified: true,
			CgroupLimits: map[string]string{"memory.max": "1610612736", "cpu.max": "100000 100000", "pids.max": "64"},
			Network: &hostruntime.NetworkEvidence{Mode: "restricted_ipv4_egress", DNS: true, HTTP: true, TCP443: true,
				PrivateDenied: true, MetadataDenied: true, GatewayDenied: true, OtherPortDenied: true,
				SpoofedIPDenied: true, SpoofedMACDenied: true, IPv6Denied: true,
				Counters: map[string]uint64{"private_drops": 2, "host_drops": 1, "other_drops": 1, "ip_spoof_drops": 1, "mac_spoof_drops": 1, "ipv6_drops": 1}},
			Storage: &hostruntime.StorageEvidence{Mode: "xfs_reflink_v1", ProbeBytes: 1 << 20, CloneVerified: true, IndependentWrites: true, ReopenedVerified: true,
				RootImageCloned: true, DataImageCloned: true, SourceImagesUnchanged: true},
		}}
	capture := hostruntime.QualificationProvenance{Version: 1, Root: g, Lane: lane, RootCompatibility: comp, LaneCompatibility: comp,
		Receipt: receipt, ReceiptSHA256: digest(receipt), StartedAt: receipt.StartedAt, CompletedAt: receipt.CompletedAt}
	if !capture.Valid() {
		t.Fatal("invalid fixture qualification")
	}
	a := hostruntime.QualificationProvenanceAcceptance{Version: 1, NodeID: node, ChallengeID: challenge, Epoch: 1,
		GenerationSHA256: lane.SHA256(), ReceiptSHA256: capture.ReceiptSHA256, ProvenanceSHA256: capture.SHA256(),
		AcceptedAt: now, ValidUntil: now.Add(15 * time.Minute)}
	key, err := executiongrant.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := executiongrant.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := signer.SignCheckpoint(executiongrant.QualificationProvenanceAcceptScope, a.SHA256(), node, a.GenerationSHA256, challenge, now, now.Add(30*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	accepted := hostruntime.AcceptedQualificationProvenance{Version: 1, Acceptance: a, Grant: grant}
	if !accepted.ValidFor(capture, signer.PublicKey()) {
		t.Fatal("invalid fixture acceptance")
	}
	intent := struct {
		Generation string    `json:"generation_sha256"`
		Operation  string    `json:"operation_id"`
		Profile    string    `json:"profile_sha256"`
		Started    time.Time `json:"started_at"`
	}{receipt.GenerationSHA256, receipt.OperationID, receipt.ProfileSHA256, receipt.StartedAt}
	op := laneDir + "/operations/" + challenge
	f.write(op+".intent.json", dvJSON(t, intent), 0600, 0, 0)
	f.write(op+".receipt.json", dvJSON(t, receipt), 0600, 0, 0)
	f.write(provenance+"/"+challenge+".capture.json", dvJSON(t, capture), 0600, 0, 0)
	f.write(provenance+"/"+challenge+".accepted.json", dvJSON(t, accepted), 0600, 0, 0)
	return capture, signer.PublicKey()
}
