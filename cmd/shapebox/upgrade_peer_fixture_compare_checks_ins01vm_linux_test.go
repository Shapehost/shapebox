//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && !ins01rollback && ins01fleet

package main

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type ins01ForwardCase struct {
	a, b    ins01FixtureSnapshot
	head    machines.UpgradeIssuerHead
	runtime ins01ForwardRuntime
	receipt upgradegrant.JournalReceipt
	out     upgradegrant.Terminal
}

func ins01ComparisonFixture() ins01ForwardCase {
	hash := func(s string) string { return ins01Digest([]byte(s)) }
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	head := machines.UpgradeIssuerHead{InstallSHA256: hash("install"), KeyID: executiongrant.KeyIDFor(key),
		PublicKey: key, HeadSHA256: hash("entry"), Sequence: 1, CanonicalBytes: 1200}
	out := upgradegrant.Terminal{Plan: hash("plan"), Authorization: hash("grant"), Outcome: "completed"}
	at := time.Unix(1800000000, 0).UTC()
	a := ins01FixtureSnapshot{
		Version: 1, Phase: "before", At: at, Nodes: 1, Install: head.InstallSHA256, IssuerKey: head.KeyID,
		Head: head.HeadSHA256, EntryBytes: head.CanonicalBytes, Authorization: out.Authorization,
		Node: strings.Repeat("a", 32), Pool: "fixture", State: "Ready", Certificate: hash("leaf"), Expires: at.Add(time.Hour),
		Sequence: 6, Heartbeat: at.Add(-time.Minute), Generation: hash("source"), Epoch: 1,
		Qualification: hash("first"), Accepted: at.Add(-time.Minute), ValidUntil: at.Add(time.Minute),
		Smoke: true, Policy: true, Scope: "linux_microvm", VCPUs: 2, Memory: 1024, Disk: 4096,
		Transition: machines.NodeMaintenanceTransitionRecord{Sequence: 1, From: "unconfigured", To: machines.NodeModeCordoned,
			Source: "capacity", ActorID: strings.Repeat("b", 32), At: at.Add(-time.Minute)},
	}
	b := a
	b.Phase, b.At, b.Heartbeat, b.Sequence = "after", at.Add(15*time.Second), at.Add(11*time.Second), 7
	b.Generation, b.Epoch, b.Qualification, b.Accepted = hash("target"), 2, hash("second"), at.Add(12*time.Second)
	c := &upgradegrant.Completion{
		Version: 1, Class: "ii", Ready: "not_claimed", FromManifestSHA256: ins01ForwardSourceManifest, ToManifestSHA256: ins01TargetManifest,
		FromGenerationSHA256: a.Generation, ToGenerationSHA256: b.Generation,
		Files: []upgradegrant.ReceiptFile{
			{Path: "/etc/shapebox-services/preflight.json", SHA256: hash("preflight"), Device: 1, Inode: 1, Mode: 0600},
			{Path: "/etc/systemd/system/shapebox-helper.service", SHA256: hash("helper"), Device: 1, Inode: 2, Mode: 0644},
			{Path: "/etc/systemd/system/shapebox-node.service", SHA256: hash("node"), Device: 1, Inode: 3, Mode: 0644},
			{Path: "/opt/shapebox-services/releases/" + ins01TargetHelper + "/node-agent", SHA256: ins01TargetHelper, Device: 1, Inode: 4, Mode: 0555},
		},
	}
	r := upgradegrant.JournalReceipt{Binding: upgradegrant.ReplayBinding{FromReceiptSHA256: a.Install, PlanSHA256: out.Plan, AuthorizationSHA256: out.Authorization},
		Stages: upgradegrant.CompletedStages(), LastStageSHA256: hash("last"), Outcome: out.Outcome, Completion: c}
	for i := range r.Stages {
		c.StageTimes = append(c.StageTimes, at.Add(time.Duration(i+1)*time.Second))
	}
	sample := func(q ins01FixtureSnapshot, offset int, helper, node, exe string) serviceinstall.INS01RuntimeSample {
		s := serviceinstall.INS01RuntimeSample{
			ObservationSHA256: hash("observation"), InstallationSHA256: hash(q.Phase), GenerationSHA256: q.Generation,
			UnitsSHA256: hash("units-" + q.Phase), PolicySHA256: hash("memory"), ExecutableSHA256: exe,
			BootID: "12345678-9abc-4def-8abc-123456789abc", HelperInvocation: strings.Repeat(helper, 32), NodeInvocation: strings.Repeat(node, 32),
			HelperPID: 20 + offset, NodePID: 21 + offset, HelperStartTicks: uint64(1 + offset), NodeStartTicks: uint64(2 + offset),
			ObservedUsec: uint64(100+offset) * 10000, CgroupDevice: 1, HostTotalBytes: 4 << 30,
			Fleet:                hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: a.VCPUs, MemoryMiB: a.Memory, DiskMiB: a.Disk},
			QualificationReserve: hostruntime.QualificationReserve{VCPUs: 1, MemoryMiB: 512, DiskMiB: 1024},
		}
		const h = "/system.slice/shapebox-helper.service"
		for i, path := range []string{"/", "/system.slice", h, h + "/persistent", h + "/smoke", h + "/supervisor", "/system.slice/shapebox-node.service"} {
			g := &s.Groups[i]
			g.Path, g.MemoryMax, g.MemorySwapMax, g.Inode = path, "max", "max", uint64(i+1)
			if i < 2 {
				g.DirectProcs, g.ChildGroups = -1, -1
			} else {
				g.Inode += uint64(offset)
			}
		}
		s.Groups[2].ChildGroups = 3
		s.Groups[5].DirectProcs, s.Groups[5].SolePID = 1, s.HelperPID
		s.Groups[6].DirectProcs, s.Groups[6].SolePID, s.Groups[6].MemoryMax, s.Groups[6].MemorySwapMax = 1, s.NodePID, "268435456", "0"
		return s
	}
	x, y := sample(a, 0, "1", "2", ins01SourceCycle[len(ins01SourceCycle)-64:]), sample(b, 10, "3", "4", ins01TargetHelper)
	b.Invocation = y.NodeInvocation
	list := func(s serviceinstall.INS01RuntimeSample, phase string, start uint64) ins01ForwardListing {
		l := ins01ForwardListing{Phase: phase, StartUsec: start, EndUsec: start + 10, Firecracker: hash("firecracker"), Jailer: hash("jailer"),
			HelperInvocation: s.HelperInvocation, NodeInvocation: s.NodeInvocation}
		l.Groups.Persistent.Inode, l.Groups.Smoke.Inode = s.Groups[3].Inode, s.Groups[4].Inode
		return l
	}
	v := ins01ForwardRuntime{Version: 1, Control: ins01FixtureOutcome{Capability: "pending", Report: "unreported"},
		Runtime: ins01FixtureRuntime{Version: 1, PlanSHA256: out.Plan, Source: x, Target: y},
		Before:  list(x, "before", x.ObservedUsec-20), After: list(y, "after", y.ObservedUsec+10)}
	return ins01ForwardCase{a, b, head, v, r, out}
}

// Re-pin modified records so a stale outer digest cannot mask a broken
// comparison between otherwise well-formed documents.
func (v ins01ForwardCase) encode(t *testing.T) (ins01ForwardFiles, ins01ForwardPins) {
	t.Helper()
	raw := func(value any) []byte { return ins01FixtureJSON(t, value) }
	bind := func(q ins01FixtureSnapshot) ([]byte, []byte) {
		plan := append(raw(ins01FixtureMaintenance(q, q.At)), '\n')
		record, err := ins01BindFixture(raw(q), plan)
		if err != nil {
			t.Fatal("invalid fixture")
		}
		return record, plan
	}
	f := ins01ForwardFiles{Issuer: raw(v.head), Receipt: raw(v.receipt)}
	f.Before, f.PlanBefore = bind(v.a)
	f.After, f.PlanAfter = bind(v.b)
	v.out.Receipt = ins01Digest(f.Receipt)
	v.runtime.Runtime.ReceiptSHA256 = v.out.Receipt
	f.Runtime, f.Terminal = raw(v.runtime), raw(v.out)
	return f, ins01ForwardPins{
		NodeDigest: ins01Digest([]byte(v.a.Node)), Install: v.a.Install, Authorization: v.a.Authorization, Plan: v.out.Plan, Receipt: v.out.Receipt,
		SourceManifest: ins01ForwardSourceManifest, TargetManifest: ins01TargetManifest, SourceHelper: ins01SourceCycle[len(ins01SourceCycle)-64:], TargetHelper: ins01TargetHelper,
		Before: ins01Digest(f.Before), After: ins01Digest(f.After), PlanBefore: ins01Digest(f.PlanBefore), PlanAfter: ins01Digest(f.PlanAfter),
		Issuer: ins01Digest(f.Issuer), Runtime: ins01Digest(f.Runtime), Terminal: ins01Digest(f.Terminal),
	}
}

func TestINS01CompareForwardReported(t *testing.T) {
	v := ins01ComparisonFixture()
	v.b.Sequence++
	v.b.Heartbeat = v.b.At.Add(-time.Second)
	v.runtime.Control = ins01FixtureOutcome{Capability: "terminal", Report: "reported"}
	f, p := v.encode(t)
	got, err := ins01CompareForwardStatus(f, p, true)
	if err != nil || got.Report != "reported" || got.Capability != "terminal" || got.InstalledAcceptance != "not_assessed" {
		t.Fatal("terminal comparison")
	}
	if _, err := ins01CompareForward(f, p); err == nil {
		t.Fatal("reported supplied as pending")
	}
	for name, change := range map[string]func(*ins01ForwardCase){
		"first sequence": func(v *ins01ForwardCase) { v.b.Sequence-- },
		"too early":      func(v *ins01ForwardCase) { v.b.Heartbeat = v.b.Accepted },
		"pending":        func(v *ins01ForwardCase) { v.runtime.Control.Capability = "pending" },
		"unreported":     func(v *ins01ForwardCase) { v.runtime.Control.Report = "unreported" },
	} {
		bad := v
		change(&bad)
		f, p := bad.encode(t)
		if _, err := ins01CompareForwardStatus(f, p, true); err == nil {
			t.Fatal("accepted", name)
		}
	}
}

func TestINS01CompareForward(t *testing.T) {
	f, p := ins01ComparisonFixture().encode(t)
	want := ins01ForwardComparison{Version: 1, Comparison: "consistent", InstalledAcceptance: "not_assessed",
		Capability: "pending", Report: "unreported", Before: p.Before, After: p.After, Runtime: p.Runtime, Receipt: p.Receipt}
	if got, err := ins01CompareForward(f, p); err != nil || got != want {
		t.Fatal("consistent private observations refused")
	}
	for name, change := range map[string]func(*ins01ForwardCase){
		"heartbeat before node start": func(v *ins01ForwardCase) { v.b.Heartbeat = v.a.At.Add(10500 * time.Millisecond) },
		"first heartbeat after verification": func(v *ins01ForwardCase) {
			v.b.Heartbeat = v.a.At.Add(12100 * time.Millisecond)
			v.b.Accepted = v.a.At.Add(13 * time.Second)
		},
		"qualification before verification": func(v *ins01ForwardCase) { v.b.Accepted = v.a.At.Add(11500 * time.Millisecond) },
		"heartbeat before reopening":        func(v *ins01ForwardCase) { v.b.Heartbeat = v.a.At.Add(5 * time.Second) },
		"capacity mismatch":                 func(v *ins01ForwardCase) { v.a.Disk--; v.b.Disk-- },
		"same node process": func(v *ins01ForwardCase) {
			v.runtime.Runtime.Target.NodePID = v.runtime.Runtime.Source.NodePID
			v.runtime.Runtime.Target.Groups[6].SolePID = v.runtime.Runtime.Source.NodePID
		},
		"issuer key":       func(v *ins01ForwardCase) { v.head.PublicKey = "invalid" },
		"issuer head":      func(v *ins01ForwardCase) { v.b.Head = v.a.IssuerKey },
		"capacity":         func(v *ins01ForwardCase) { v.b.Disk-- },
		"qualification":    func(v *ins01ForwardCase) { v.b.Qualification = v.a.Qualification },
		"sequence":         func(v *ins01ForwardCase) { v.b.Sequence = v.a.Sequence },
		"manifest":         func(v *ins01ForwardCase) { v.receipt.Completion.FromManifestSHA256 = v.a.Head },
		"completion time":  func(v *ins01ForwardCase) { v.receipt.Completion.StageTimes[12] = v.b.At.Add(time.Second) },
		"compact receipt":  func(v *ins01ForwardCase) { v.receipt.Completion = nil },
		"wrong generation": func(v *ins01ForwardCase) { v.receipt.Completion.ToGenerationSHA256 = v.b.Qualification },
		"wrong plan":       func(v *ins01ForwardCase) { v.receipt.Binding.PlanSHA256 = v.a.Head },
		"settled":          func(v *ins01ForwardCase) { v.runtime.Control.Report = "reported" },
		"terminal echo":    func(v *ins01ForwardCase) { v.runtime.Control.Capability = "terminal" },
		"node invocation":  func(v *ins01ForwardCase) { v.b.Invocation = v.runtime.Before.NodeInvocation },
		"scan overlap":     func(v *ins01ForwardCase) { v.runtime.Before.EndUsec = v.runtime.Runtime.Target.ObservedUsec },
		"workload":         func(v *ins01ForwardCase) { v.runtime.After.Groups.Smoke.Populated = true },
		"inode":            func(v *ins01ForwardCase) { v.runtime.Before.Groups.Persistent.Inode++ },
		"wrong executable": func(v *ins01ForwardCase) { v.runtime.Runtime.Target.ExecutableSHA256 = v.a.Head },
		"policy":           func(v *ins01ForwardCase) { v.runtime.Runtime.Target.PolicySHA256 = v.a.Head },
		"extra member":     func(v *ins01ForwardCase) { v.runtime.Runtime.Source.Groups[3].DirectProcs++ },
		"extra child":      func(v *ins01ForwardCase) { v.runtime.Runtime.Target.Groups[4].ChildGroups++ },
		"wrong supervisor": func(v *ins01ForwardCase) { v.runtime.Runtime.Target.Groups[5].SolePID++ },
		"changed limit":    func(v *ins01ForwardCase) { v.runtime.Runtime.Source.Groups[6].MemoryMax = "max" },
	} {
		t.Run(name, func(t *testing.T) {
			v := ins01ComparisonFixture()
			change(&v)
			files, pins := v.encode(t)
			if got, err := ins01CompareForward(files, pins); err == nil || got != (ins01ForwardComparison{}) {
				t.Fatal("inconsistent evidence accepted")
			}
		})
	}
}

func TestINS01CompareForwardOriginals(t *testing.T) {
	f, p := ins01ComparisonFixture().encode(t)
	refuse := func(name string, files ins01ForwardFiles, pins ins01ForwardPins) {
		t.Helper()
		if got, err := ins01CompareForward(files, pins); err == nil || got != (ins01ForwardComparison{}) {
			t.Error(name)
		}
	}
	for _, name := range []string{"procs", "processes", "children"} {
		for _, bad := range []string{"null", "[{}]", "[123]"} {
			files, pins := f, p
			key := `"` + name + `":`
			files.Runtime = bytes.Replace(f.Runtime, []byte(key+"[]"), []byte(key+bad), 1)
			pins.Runtime = ins01Digest(files.Runtime)
			refuse(name+bad, files, pins)
		}
	}
	for _, plan := range [][]byte{f.PlanBefore, f.PlanAfter[:len(f.PlanAfter)-1], append(bytes.Clone(f.PlanAfter), '\n')} {
		files, pins := f, p
		files.PlanAfter, pins.PlanAfter = plan, ins01Digest(plan)
		refuse("GET body", files, pins)
	}
	for _, raw := range [][]byte{append(bytes.Clone(f.After), '\n'), f.Before, bytes.Repeat([]byte("x"), 24<<10+1)} {
		files, pins := f, p
		files.After, pins.After = raw, ins01Digest(raw)
		refuse("record", files, pins)
	}
	files, pins := f, p
	files.Terminal = bytes.Replace(f.Terminal, []byte(`"outcome":`), []byte(`"outcome":"completed","outcome":`), 1)
	pins.Terminal = ins01Digest(files.Terminal)
	refuse("duplicate", files, pins)
	pins = p
	pins.NodeDigest = p.Plan
	refuse("node pin", f, pins)
	pins = p
	pins.Runtime = p.After
	refuse("runtime pin", f, pins)
}
