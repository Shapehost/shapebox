package hostruntime

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// maximalRebootGraph builds a valid graph with exactly MaxRebootGraphNodes
// nodes whose canonical encoding is exactly MaxRebootContractBytes: the
// largest inventory the contract admits. Node paths are lengthened, within
// the 4096-byte path bound, until the encoding lands on the byte bound.
func maximalRebootGraph(t *testing.T) (RecoveryGraph, RebootRetirementCommand, RebootRetirementResult) {
	t.Helper()
	g, c, r := rebootFixture()
	owner := g.Owners[0].OwnerOperationID
	parent := "fleet/" + owner + "/ownership/"
	template := g.Nodes[len(g.Nodes)-1]
	for i := 0; len(g.Nodes) < MaxRebootGraphNodes; i++ {
		n := template
		n.Path = fmt.Sprintf("%s%05d", parent, i)
		n.Identity = ObjectIdentity{1, uint64(100_000 + i)}
		g.Nodes = append(g.Nodes, n)
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].key() < g.Nodes[j].key() })
	size := func() int {
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatal(err)
		}
		return len(raw)
	}
	remaining := MaxRebootContractBytes - size()
	if remaining <= 0 {
		t.Fatal("node bound alone exceeds the byte bound", remaining)
	}
	// 'x' encodes as one byte, and each numeric prefix is unique and fixed
	// width, so lengthening keeps the canonical order.
	for i := range g.Nodes {
		if remaining == 0 {
			break
		}
		if !strings.HasPrefix(g.Nodes[i].Path, parent) || strings.HasSuffix(g.Nodes[i].Path, ".json") {
			continue
		}
		grow := min(4096-len(g.Nodes[i].Path), remaining)
		g.Nodes[i].Path += strings.Repeat("x", grow)
		remaining -= grow
	}
	if remaining != 0 || size() != MaxRebootContractBytes || len(g.Nodes) != MaxRebootGraphNodes || !g.Valid() {
		t.Fatal("maximal graph not at the bound", size(), len(g.Nodes), remaining, g.Valid())
	}
	c.Registration.GraphSHA256 = g.SHA256()
	c.RegistrationSHA256 = c.Registration.SHA256()
	if !c.ValidFor(g) {
		t.Fatal("maximal graph command invalid")
	}
	r.CommandSHA256 = c.SHA256For(g)
	r.RetirementJournalSHA256 = c.RetirementJournalSHA256For(g)
	if !r.ValidFor(c, g) {
		t.Fatal("maximal graph result invalid")
	}
	return g, c, r
}

// maximalRebootGeneration fills every optional or variable-length field of a
// generation at its largest encodable value. It need not be valid: it only
// sizes envelopes.
func maximalRebootGeneration(base HostGeneration) HostGeneration {
	digest := strings.Repeat("e", 64)
	maxInt := int64(math.MaxInt64)
	g := base
	g.Kernel = strings.Repeat("<", 512) // JSON escapes each < as six bytes
	g.Architecture = strings.Repeat("<", 32)
	g.CgroupDevice, g.CgroupInode = math.MaxUint64, math.MaxUint64
	g.WorkspaceDevice, g.WorkspaceInode, g.FilesystemType = math.MaxUint64, math.MaxUint64, math.MaxInt64
	g.PreflightPolicySHA256, g.RuntimeProfileSHA256 = digest, digest
	g.Artifacts = &RuntimeArtifacts{Initrd: digest, Architecture: g.Architecture, Helper: digest, Firecracker: digest, Jailer: digest, Kernel: digest, RootFS: digest, DataDisk: digest}
	envelope := ResourceEnvelope{Version: 1, Policy: resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: math.MaxUint64, SwapMaxBytes: math.MaxUint64, TransferSlots: math.MaxUint32}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: math.MaxUint64, HelperReserveBytes: math.MaxUint64, NodeReserveBytes: math.MaxUint64, RuntimeBudgetBytes: math.MaxUint64}},
		HostTotalBytes: math.MaxUint64, Fleet: FleetLimits{UIDBase: math.MaxUint32, GIDBase: math.MaxUint32, VCPUs: maxInt, MemoryMiB: maxInt, DiskMiB: maxInt}, QualificationReserve: &QualificationReserve{VCPUs: maxInt, MemoryMiB: maxInt, DiskMiB: maxInt}, NodeExecutableSHA256: digest}
	for _, p := range resourceCgroupPaths {
		envelope.Cgroups = append(envelope.Cgroups, ResourceCgroup{Path: p, MemoryMax: "9223372036854775807", MemorySwapMax: "9223372036854775807"})
	}
	g.ResourceEnvelope = &envelope
	g.RuntimeProfile = &runtimeprofile.Shape{Version: 1, VCPUs: maxInt, MemoryMiB: maxInt, OverheadMiB: maxInt, DiskMiB: maxInt, SnapshotMiB: maxInt, PidsMax: maxInt, Network: runtimeprofile.NetworkLimits{EgressKbps: maxInt, IngressKbps: maxInt, EgressPacketsPerSecond: maxInt, NewConnectionsPerSecond: maxInt, MaxConnections: maxInt}}
	return g
}

// maximalRebootGrant sets every grant field. The control plane signs only
// 32-character identifiers, 64-character digests and constant scopes; each
// field here is 128 characters.
func maximalRebootGrant() executiongrant.Grant {
	id := strings.Repeat("f", 128)
	at := time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.FixedZone("", -(23*3600+59*60)))
	return executiongrant.Grant{Payload: executiongrant.Payload{PreviewRouteID: id, PreviewAttachmentID: id, FileTransferID: id, DesktopSessionID: id, DesktopAttachmentID: id, PTYSessionID: id, FileOperationID: id, ExecOperationID: id, StopOperationID: id, DeleteOperationID: id, Version: math.MaxInt, Scope: id, KeyID: id, CommandSHA256: id, NodeID: id, NodeGenerationSHA256: id, OperationID: id, IssuedAt: at, ExpiresAt: at}, Signature: strings.Repeat("f", 128)}
}

func encodedLen(t *testing.T, v any) int {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return len(raw)
}

// CKP-19: the reboot HTTP bodies carry at most two canonical contract
// artifacts of at most MaxRebootContractBytes each. Before this, the control
// plane refused every body over 8 MiB, so a registration whose graph neared
// its 8 MiB bound could never be submitted. This builds the largest valid
// inventory (16,384 nodes, canonical graph exactly 8 MiB) and checks each body
// that carries it against its wire bound, then measures the largest envelope
// (everything that is not an artifact) of every reply and request that
// carries a command and its graph, and checks that two maximal artifacts plus
// that envelope fit MaxRebootAuthorityBytes.
func TestRebootWireBoundsCoverMaximalContracts(t *testing.T) {
	g, c, r := maximalRebootGraph(t)
	graph, command := encodedLen(t, g), encodedLen(t, c)

	// The registration request, exactly as the user client encodes
	// machines.RebootRegistration (registration, then graph).
	registration := encodedLen(t, struct {
		Registration RecoveryRootRegistration `json:"registration"`
		Graph        RecoveryGraph            `json:"graph"`
	}{c.Registration, g})
	t.Logf("maximal graph: %d nodes, %d bytes; registration request %d bytes (bound %d)", len(g.Nodes), graph, registration, MaxRebootRegistrationBytes)
	if registration <= 8<<20 {
		t.Fatal("maximal registration fits the former 8 MiB ingress; the fixture no longer reproduces CKP-19", registration)
	}
	if registration > MaxRebootRegistrationBytes {
		t.Fatal("maximal registration exceeds its wire bound", registration)
	}

	// One more byte of graph is not a valid contract: the byte bound, not the
	// transport, refuses it.
	over := g
	over.Nodes = append([]RecoveryGraphNode(nil), g.Nodes...)
	for i := range over.Nodes {
		if strings.HasSuffix(over.Nodes[i].Path, "x") && len(over.Nodes[i].Path) < 4096 {
			over.Nodes[i].Path += "x"
			break
		}
	}
	if encodedLen(t, over) != MaxRebootContractBytes+1 || over.Valid() {
		t.Fatal("graph one byte over the contract bound accepted")
	}

	generation := maximalRebootGeneration(r.CurrentGeneration)
	result := r
	result.CurrentGeneration = generation
	result.TerminationBasis = strings.Repeat("f", 64)
	grant := maximalRebootGrant()
	envelopes := map[string]int{}

	execution := encodedLen(t, RebootRetirementExecution{Command: c, Graph: g, Grant: grant})
	envelopes["retirement execution"] = execution - command - graph
	receipt := encodedLen(t, RebootRetirementReceipt{Command: c, Graph: g, Result: result})
	envelopes["retirement receipt"] = receipt - command - graph

	cc, cg := RebootCollectionCommand{Registration: c.Registration, OperationID: c.OperationID}, RecoveryGraph{}
	id := strings.Repeat("f", 128)
	repair := RebootCollectionRepair{Version: math.MaxInt, OperationID: id, CommandSHA256: id, Generation: math.MaxInt, IssuedAt: grant.Payload.IssuedAt, ExpiresAt: grant.Payload.ExpiresAt}
	authority := RebootCollectionAuthority{Version: math.MaxInt, OperationID: id, CommandSHA256: id, Generation: math.MaxInt, RepairSHA256: id}
	collection := encodedLen(t, RebootCollectionExecution{Command: cc, Graph: cg, Authority: authority, Repair: &repair, Grant: grant})
	envelopes["collection execution"] = collection - encodedLen(t, cc) - encodedLen(t, cg)

	completion := encodedLen(t, struct {
		OperationID string                 `json:"operation_id"`
		Result      RebootRetirementResult `json:"result"`
	}{id, result})
	envelopes["retirement completion"] = completion
	if completion > MaxRebootCompletionBytes {
		t.Fatal("maximal retirement completion exceeds its wire bound", completion)
	}

	largest := 0
	for name, n := range envelopes {
		t.Logf("%s envelope %d bytes", name, n)
		largest = max(largest, n)
	}
	t.Logf("maximal execution %d, receipt %d bytes; authority bound %d, envelope allowance %d", execution, receipt, MaxRebootAuthorityBytes, MaxRebootEnvelopeBytes)
	// Each reply or request below holds two artifacts that may each reach
	// MaxRebootContractBytes; the measured envelope must fit with a margin.
	if largest*4 > MaxRebootEnvelopeBytes || 2*MaxRebootContractBytes+largest > MaxRebootAuthorityBytes {
		t.Fatal("envelope allowance does not cover the largest envelope with a 4x margin", largest, MaxRebootEnvelopeBytes)
	}
	if execution > MaxRebootAuthorityBytes || receipt > MaxRebootAuthorityBytes {
		t.Fatal("maximal reply exceeds the authority bound", execution, receipt)
	}
	// The registration request has no envelope beyond its two JSON keys.
	if registration-graph-encodedLen(t, c.Registration) != len(`{"registration":,"graph":}`) {
		t.Fatal("registration request envelope changed", registration-graph)
	}
	if MaxRebootAuthorityBytes != MaxRebootRegistrationBytes+MaxRebootEnvelopeBytes || MaxRebootRegistrationBytes != 2*MaxRebootContractBytes || MaxRebootCompletionBytes != MaxRebootContractBytes || MaxRebootCollectionResultBytes > MaxRebootCompletionBytes {
		t.Fatal("reboot wire bounds no longer derive from the contract bound")
	}
}
