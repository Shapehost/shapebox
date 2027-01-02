//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback && ins01fleet

package main

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/fsidentity"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// The two compact records already contain the SQL snapshots. Preserve
// the independent authenticated GET responses including their final LF.
type ins01ForwardFiles struct {
	Before, After, PlanBefore, PlanAfter []byte
	Issuer, Runtime, Terminal, Receipt   []byte
}

// The caller supplies independent SHA-256 pins, including the digest of
// the ASCII node ID. Plan identifies the upgrade, distinct from both GETs.
type ins01ForwardPins struct {
	NodeDigest, Install, Authorization, Plan, Receipt string
	SourceManifest, TargetManifest                    string
	SourceHelper, TargetHelper                        string
	Before, After, PlanBefore, PlanAfter              string
	Issuer, Runtime, Terminal                         string
}

type ins01ForwardComparison struct {
	Version                         int
	Comparison, InstalledAcceptance string
	Capability, Report              string
	Before, After, Runtime, Receipt string
}

const ins01ForwardSourceManifest = "2f2b4a293b977e2567cf0e88a5a9ff42bbb584f4f84fae2b99958e16859ebf26"

func ins01ForwardInput(raw []byte, pin string, limit int) bool {
	return len(raw) >= 2 && len(raw) <= limit && raw[0] == '{' && ins01ExpectedPin(pin) && ins01Digest(raw) == pin
}

func ins01ForwardDecode(raw []byte, pin string, limit int, dst any) bool {
	return ins01ForwardInput(raw, pin, limit) && raw[len(raw)-1] == '}' && ins01FixtureDecode(raw, limit, dst)
}

func ins01ForwardRecord(raw, plan []byte, pin, getPin string) (ins01FixtureSnapshot, bool) {
	var q ins01FixtureSnapshot
	var record struct {
		Snapshot json.RawMessage `json:"snapshot"`
	}
	if !ins01ForwardInput(raw, pin, 24<<10) || !ins01ForwardInput(plan, getPin, 16<<10) ||
		!bytes.HasSuffix(plan, []byte("}\n")) || json.Unmarshal(raw, &record) != nil {
		return q, false
	}
	// Re-encoding both typed fields detects omissions, duplicate members,
	// unexpected fields and changes to either embedded original.
	bound, err := ins01BindFixture(record.Snapshot, plan)
	if err != nil || !bytes.Equal(raw, bound) || json.Unmarshal(record.Snapshot, &q) != nil {
		return ins01FixtureSnapshot{}, false
	}
	return q, true
}

// Compare only what survives the private exchange. The registration,
// first qualification witness, live queries and process handles stay with
// the original observer. The caller separately authenticates the signed
// grant and checks the installed files and complete linked journal.
func ins01CompareForward(f ins01ForwardFiles, want ins01ForwardPins) (ins01ForwardComparison, error) {
	return ins01CompareForwardStatus(f, want, false)
}

// Pin the expected mode independently. These private files can corroborate
// a later terminal heartbeat, but cannot prove the database commit alone.
func ins01CompareForwardStatus(f ins01ForwardFiles, want ins01ForwardPins, reported bool) (ins01ForwardComparison, error) {
	var zero ins01ForwardComparison
	var head machines.UpgradeIssuerHead
	var out upgradegrant.Terminal
	var r upgradegrant.JournalReceipt
	var v ins01ForwardRuntime
	if !ins01ForwardDecode(f.Issuer, want.Issuer, 4096, &head) || head.Sequence != 1 ||
		head.InstallSHA256 != want.Install || executiongrant.KeyIDFor(head.PublicKey) != head.KeyID ||
		!ins01ForwardDecode(f.Terminal, want.Terminal, 4096, &out) || !out.Valid() ||
		out.Authorization != want.Authorization || out.Plan != want.Plan || !ins01ExpectedPin(out.Plan) || out.Receipt != want.Receipt ||
		!ins01ForwardDecode(f.Receipt, want.Receipt, 16<<10, &r) || !r.ValidCompletion() ||
		r.Binding.FromReceiptSHA256 != want.Install || r.Binding.AuthorizationSHA256 != out.Authorization || r.Binding.PlanSHA256 != out.Plan ||
		!ins01ExpectedPin(r.LastStageSHA256) || !ins01ForwardDecode(f.Runtime, want.Runtime, 32<<10, &v) {
		return zero, errINS01Peer
	}
	a, okA := ins01ForwardRecord(f.Before, f.PlanBefore, want.Before, want.PlanBefore)
	b, okB := ins01ForwardRecord(f.After, f.PlanAfter, want.After, want.PlanAfter)
	if !okA || !okB || a.Phase != "before" || b.Phase != "after" || ins01Digest([]byte(a.Node)) != want.NodeDigest ||
		a.Node != b.Node || a.Certificate != b.Certificate || !a.Expires.Equal(b.Expires) || a.Pool != b.Pool ||
		a.Transition != b.Transition || a.VCPUs != b.VCPUs || a.Memory != b.Memory || a.Disk != b.Disk ||
		a.Sequence >= b.Sequence || a.Epoch >= b.Epoch || a.Qualification == b.Qualification ||
		a.Install != head.InstallSHA256 || a.Install != b.Install || a.IssuerKey != head.KeyID || a.IssuerKey != b.IssuerKey ||
		a.Head != head.HeadSHA256 || a.Head != b.Head || a.EntryBytes != head.CanonicalBytes || a.EntryBytes != b.EntryBytes ||
		a.Authorization != out.Authorization || a.Authorization != b.Authorization {
		return zero, errINS01Peer
	}
	// The first target heartbeat is released after node_started. Its
	// confirmation precedes node_verified, which releases qualification.
	// A later snapshot may already carry a subsequent heartbeat.
	c := r.Completion
	last := c.StageTimes[len(c.StageTimes)-1]
	if reported {
		if v.Control != (ins01FixtureOutcome{Capability: "terminal", Report: "reported"}) ||
			b.Sequence <= a.Sequence+1 || !b.Heartbeat.After(last) || !b.Heartbeat.After(b.Accepted) {
			return zero, errINS01Peer
		}
	} else if v.Control != (ins01FixtureOutcome{Capability: "pending", Report: "unreported"}) || b.Accepted.Before(b.Heartbeat) {
		return zero, errINS01Peer
	}
	if want.SourceManifest != ins01ForwardSourceManifest || want.TargetManifest != ins01TargetManifest ||
		!ins01ExpectedPin(want.SourceHelper) || !strings.HasSuffix(ins01SourceCycle, ","+want.SourceHelper) || want.TargetHelper != ins01TargetHelper ||
		c.FromManifestSHA256 != want.SourceManifest || c.ToManifestSHA256 != want.TargetManifest ||
		c.FromGenerationSHA256 != a.Generation || c.ToGenerationSHA256 != b.Generation ||
		!a.At.Before(c.StageTimes[0]) || b.Heartbeat.Before(c.StageTimes[10]) ||
		b.Sequence == a.Sequence+1 && b.Heartbeat.After(c.StageTimes[11]) ||
		b.Accepted.Before(c.StageTimes[11]) || last.After(b.At) || len(c.Files) != 4 || c.Files[3].SHA256 != want.TargetHelper ||
		!v.matches(a, b, want) {
		return zero, errINS01Peer
	}
	for _, file := range c.Files {
		if !ins01ExpectedPin(file.SHA256) {
			return zero, errINS01Peer
		}
	}
	return ins01ForwardComparison{
		Version: 1, Comparison: "consistent", InstalledAcceptance: "not_assessed",
		Capability: v.Control.Capability, Report: v.Control.Report,
		Before: want.Before, After: want.After, Runtime: want.Runtime, Receipt: want.Receipt,
	}, nil
}

type ins01ForwardRuntime struct {
	Version int                 `json:"version"`
	Control ins01FixtureOutcome `json:"control_plane"`
	Runtime ins01FixtureRuntime `json:"observed_runtime"`
	Before  ins01ForwardListing `json:"before"`
	After   ins01ForwardListing `json:"after"`
}

// The pinned fixture permits only literal [] in each membership list.
// The exact JSON round trip also rejects null, omissions and extra entries
// that encoding/json would otherwise discard when decoding fixed arrays.
type ins01ForwardGroup struct {
	Inode     uint64      `json:"inode"`
	Populated bool        `json:"populated"`
	Processes [0]struct{} `json:"processes"`
	Children  [0]struct{} `json:"children"`
}

type ins01ForwardListing struct {
	Phase            string      `json:"phase"`
	StartUsec        uint64      `json:"start_usec"`
	EndUsec          uint64      `json:"end_usec"`
	Firecracker      string      `json:"firecracker"`
	Jailer           string      `json:"jailer"`
	HelperInvocation string      `json:"helper_invocation"`
	NodeInvocation   string      `json:"node_invocation"`
	Procs            [0]struct{} `json:"procs"`
	Groups           struct {
		Persistent ins01ForwardGroup `json:"persistent"`
		Smoke      ins01ForwardGroup `json:"smoke"`
	} `json:"groups"`
}

func (v ins01ForwardRuntime) matches(a, b ins01FixtureSnapshot, want ins01ForwardPins) bool {
	r := v.Runtime
	x, y := r.Source, r.Target
	return v.Version == 1 &&
		r.Version == 1 && r.PlanSHA256 == want.Plan && r.ReceiptSHA256 == want.Receipt &&
		x.ExecutableSHA256 == want.SourceHelper && y.ExecutableSHA256 == want.TargetHelper &&
		x.ObservationSHA256 == y.ObservationSHA256 && x.InstallationSHA256 != y.InstallationSHA256 && x.UnitsSHA256 != y.UnitsSHA256 &&
		x.BootID == y.BootID && x.HostTotalBytes == y.HostTotalBytes && x.CgroupDevice == y.CgroupDevice &&
		x.Fleet == y.Fleet && x.QualificationReserve == y.QualificationReserve && x.PolicySHA256 == y.PolicySHA256 &&
		x.HelperPID != y.HelperPID && x.NodePID != y.NodePID &&
		x.HelperStartTicks < y.HelperStartTicks && x.NodeStartTicks < y.NodeStartTicks &&
		x.HelperInvocation != y.HelperInvocation && x.NodeInvocation != y.NodeInvocation &&
		x.HelperInvocation != y.NodeInvocation && x.NodeInvocation != y.HelperInvocation &&
		v.Before.Firecracker == v.After.Firecracker && v.Before.Jailer == v.After.Jailer &&
		v.Before.EndUsec <= x.ObservedUsec && x.ObservedUsec < y.ObservedUsec && y.ObservedUsec <= v.After.StartUsec &&
		v.Before.matches(x, a) && v.After.matches(y, b) && ins01ForwardControls(x, y)
}

func (l ins01ForwardListing) matches(s serviceinstall.INS01RuntimeSample, q ins01FixtureSnapshot) bool {
	return l.Phase == q.Phase && l.StartUsec > 0 && l.StartUsec < l.EndUsec &&
		ins01ExpectedPin(l.Firecracker) && ins01ExpectedPin(l.Jailer) && l.Firecracker != l.Jailer &&
		l.HelperInvocation == s.HelperInvocation && l.NodeInvocation == s.NodeInvocation &&
		!l.Groups.Persistent.Populated && l.Groups.Persistent.Inode == s.Groups[3].Inode &&
		!l.Groups.Smoke.Populated && l.Groups.Smoke.Inode == s.Groups[4].Inode &&
		s.GenerationSHA256 == q.Generation && (q.Invocation == "" || q.Invocation == s.NodeInvocation) &&
		ins01ExpectedPin(s.ObservationSHA256) && ins01ExpectedPin(s.InstallationSHA256) &&
		ins01ExpectedPin(s.PolicySHA256) && ins01ExpectedPin(s.UnitsSHA256) && fsidentity.ValidUUID(s.BootID) &&
		s.HelperPID > 1 && s.NodePID > 1 && s.HelperPID != s.NodePID && s.HelperStartTicks > 0 && s.NodeStartTicks > 0 &&
		upgradegrant.ValidServiceInvocation(s.HelperInvocation) && upgradegrant.ValidServiceInvocation(s.NodeInvocation) &&
		s.HelperInvocation != s.NodeInvocation && s.CgroupDevice != 0 && s.Fleet.Valid() && s.QualificationReserve.Valid() &&
		q.VCPUs == s.Fleet.VCPUs && q.Memory == s.Fleet.MemoryMiB && q.Disk == s.Fleet.DiskMiB &&
		s.HostTotalBytes > uint64(s.Fleet.MemoryMiB+s.QualificationReserve.MemoryMiB)<<20
}

// The signed policy body and the process records behind UnitsSHA256
// remain separate evidence. Check the visible limits and all seven slots.
func ins01ForwardControls(x, y serviceinstall.INS01RuntimeSample) bool {
	const helper = "/system.slice/shapebox-helper.service"
	paths := [...]string{"/", "/system.slice", helper, helper + "/persistent", helper + "/smoke", helper + "/supervisor", "/system.slice/shapebox-node.service"}
	for i, g := range x.Groups {
		next := y.Groups[i]
		if g.Path != paths[i] || g.ResourceCgroup != next.ResourceCgroup || i < 2 && g.Inode != next.Inode ||
			i == 2 && g.Inode == next.Inode || !ins01ForwardLimit(g.MemoryMax, 1) || !ins01ForwardLimit(g.MemorySwapMax, 0) {
			return false
		}
	}
	for _, s := range []serviceinstall.INS01RuntimeSample{x, y} {
		seen := make(map[uint64]bool)
		counts := [7][3]int{{-1, -1, 0}, {-1, -1, 0}, {0, 3, 0}, {}, {}, {1, 0, s.HelperPID}, {1, 0, s.NodePID}}
		for i, g := range s.Groups {
			have := [3]int{g.DirectProcs, g.ChildGroups, g.SolePID}
			if g.Inode == 0 || seen[g.Inode] || counts[i] != have {
				return false
			}
			seen[g.Inode] = true
		}
	}
	g := x.Groups
	tenant, reserve := uint64(x.Fleet.MemoryMiB)<<20, uint64(x.QualificationReserve.MemoryMiB)<<20
	return g[0].MemoryMax == "max" && g[0].MemorySwapMax == "max" && g[6].MemorySwapMax == "0" && g[6].MemoryMax != "max" &&
		ins01ForwardLimit(g[1].MemoryMax, tenant+reserve) && ins01ForwardLimit(g[2].MemoryMax, tenant+reserve) &&
		ins01ForwardLimit(g[3].MemoryMax, tenant) && ins01ForwardLimit(g[4].MemoryMax, reserve)
}

func ins01ForwardLimit(value string, minimum uint64) bool {
	n, err := strconv.ParseUint(value, 10, 63)
	return value == "max" || err == nil && strconv.FormatUint(n, 10) == value && n >= minimum
}
