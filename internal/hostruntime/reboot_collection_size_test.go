package hostruntime

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"testing"

	"github.com/ccycv/agents-cloud/internal/resourcepolicy"
	"github.com/ccycv/agents-cloud/internal/runtimeprofile"
)

// CKP-13: the helper returns the collection receipt only after deleting the
// storage, so the client's response bound must admit the largest valid
// receipt. This builds one whose intent is exactly MaxRebootContractBytes (the
// rebootHash ceiling ValidFor depends on), with a current generation that
// maximizes every optional or variable-length field, and checks that its
// helper encoding fits MaxRebootCollectionResultBytes with room left for a
// maximal resource envelope and runtime profile. One more byte of resources
// makes the receipt invalid, so no valid receipt carries more resources.
func TestRebootCollectionLargestValidResultFitsHelperBound(t *testing.T) {
	g, _, _, c, base := rebootCollectionContract(t)
	owner := g.Owners[0]
	parent := "fleet/" + owner.OwnerOperationID + "/ownership"
	digest := strings.Repeat("e", 64)
	current := base.CurrentGeneration
	// JSON escapes '<' as <: a 512-byte kernel encodes to 3 KiB.
	current.Kernel = strings.Repeat("<", 512)
	current.CgroupDevice, current.CgroupInode = math.MaxUint64, math.MaxUint64
	current.PreflightPolicySHA256 = digest
	current.Artifacts = &RuntimeArtifacts{Initrd: digest, Architecture: current.Architecture, Helper: current.HelperSHA256, Firecracker: digest, Jailer: digest, Kernel: digest, RootFS: digest, DataDisk: digest}
	current.WorkspaceDevice, current.WorkspaceInode, current.FilesystemType = math.MaxUint64, math.MaxUint64, math.MaxInt64
	if !rebootGenerationValid(current) {
		t.Fatal("maximal current generation invalid")
	}
	quarantine := ObjectIdentity{1, math.MaxUint64}
	intentSize := func(resources []RebootCollectionResource) int {
		raw, err := json.Marshal(rebootCollectionIntentFor(c, g, resources))
		if err != nil {
			t.Fatal(err)
		}
		return len(raw)
	}
	resources := append([]RebootCollectionResource(nil), base.Resources...)
	size := intentSize(resources)
	const maxPath = 4096
	entry := func(i, pathLen int) RebootCollectionResource {
		prefix := fmt.Sprintf("%s/%05d", parent, i)
		return RebootCollectionResource{Path: prefix + strings.Repeat("x", pathLen-len(prefix)), Type: "directory", Identity: ObjectIdentity{1, uint64(1_000_000 + i)}, UID: owner.RuntimeUID, GID: owner.RuntimeGID, Mode: 0700}
	}
	encoded := func(r RebootCollectionResource) int {
		raw, _ := json.Marshal(r)
		return len(raw) + 1 // separating comma
	}
	// Fill with near-maximal-path directories, then lengthen them so the
	// intent lands exactly on the ceiling.
	first := len(resources)
	for i := 0; len(resources) < MaxRebootCollectionResources; i++ {
		next := entry(i, maxPath-64)
		if size+encoded(next) > MaxRebootContractBytes {
			break
		}
		resources = append(resources, next)
		size += encoded(next)
	}
	for i := first; i < len(resources) && size < MaxRebootContractBytes; i++ {
		grow := min(maxPath-len(resources[i].Path), MaxRebootContractBytes-size)
		resources[i].Path += strings.Repeat("x", grow)
		size += grow
	}
	sort.Slice(resources, func(i, j int) bool { return resources[i].Path < resources[j].Path })
	if got := intentSize(resources); got != MaxRebootContractBytes {
		t.Fatal("intent not at the ceiling", got)
	}
	r := NewRebootCollectionResult(c, g, resources, quarantine, current, base.CompletedAt)
	if !r.ValidFor(c, g) {
		t.Fatal("largest receipt invalid")
	}
	var helper bytes.Buffer // exactly as the helper writes it
	if err := json.NewEncoder(&helper).Encode(r); err != nil {
		t.Fatal(err)
	}
	// Room for the optional fields this fixture cannot validly populate, each
	// at its largest encodable value.
	maxInt := int64(math.MaxInt64)
	envelope := ResourceEnvelope{Version: 1, Policy: resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: math.MaxUint64, SwapMaxBytes: math.MaxUint64, TransferSlots: math.MaxUint32}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: math.MaxUint64, HelperReserveBytes: math.MaxUint64, NodeReserveBytes: math.MaxUint64, RuntimeBudgetBytes: math.MaxUint64}},
		HostTotalBytes: math.MaxUint64, Fleet: FleetLimits{UIDBase: math.MaxUint32, GIDBase: math.MaxUint32, VCPUs: maxInt, MemoryMiB: maxInt, DiskMiB: maxInt}, QualificationReserve: &QualificationReserve{VCPUs: maxInt, MemoryMiB: maxInt, DiskMiB: maxInt}, NodeExecutableSHA256: digest}
	for _, p := range resourceCgroupPaths {
		envelope.Cgroups = append(envelope.Cgroups, ResourceCgroup{Path: p, MemoryMax: "9223372036854775807", MemorySwapMax: "9223372036854775807"})
	}
	extra, _ := json.Marshal(HostGeneration{ResourceEnvelope: &envelope, RuntimeProfile: &runtimeprofile.Shape{Version: 1, VCPUs: maxInt, MemoryMiB: maxInt, OverheadMiB: maxInt, DiskMiB: maxInt, SnapshotMiB: maxInt, PidsMax: maxInt, Network: runtimeprofile.NetworkLimits{EgressKbps: maxInt, IngressKbps: maxInt, EgressPacketsPerSecond: maxInt, NewConnectionsPerSecond: maxInt, MaxConnections: maxInt}}, RuntimeProfileSHA256: digest})
	t.Logf("largest valid receipt %d bytes, optional-field allowance %d, bound %d", helper.Len(), len(extra), MaxRebootCollectionResultBytes)
	if helper.Len()+len(extra) > MaxRebootCollectionResultBytes {
		t.Fatal("largest valid receipt exceeds the helper response bound", helper.Len(), len(extra))
	}
	if helper.Len() <= 512<<10 {
		t.Fatal("fixture is not near the contract ceiling", helper.Len())
	}
	// One more byte of resources pushes the intent over the hash ceiling.
	over := append([]RebootCollectionResource(nil), resources...)
	grown := false
	for i := range over {
		if strings.HasPrefix(over[i].Path, parent+"/") && len(over[i].Path) < maxPath {
			over[i].Path += "x"
			grown = true
			break
		}
	}
	if !grown || intentSize(over) != MaxRebootContractBytes+1 {
		t.Fatal("over-ceiling fixture not one byte over")
	}
	if r := NewRebootCollectionResult(c, g, over, quarantine, current, base.CompletedAt); r.ValidFor(c, g) {
		t.Fatal("receipt beyond the intent ceiling accepted")
	}
}
