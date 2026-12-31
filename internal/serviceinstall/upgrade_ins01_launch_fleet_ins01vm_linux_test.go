//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01fleet && !ins01rollback

package serviceinstall

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestINS01ForwardRuntimeRefusal(t *testing.T) {
	out, report, why := INS01LaunchFleet(t.Context(), INS01LaunchInput{})
	if why != "launch-request" || out != (upgradegrant.Terminal{}) || report != (INS01ForwardRuntimeReport{}) {
		t.Fatal("invalid launch published private evidence")
	}
}

// Use a signed policy-only fixture. Neither the target plan nor the target
// generation may be selected by a submitted heartbeat.
func TestINS01ForwardRuntimeTarget(t *testing.T) {
	f := newUpgradeFixture(t)
	f.e.Installed.Config.ResourceEnvelope = false
	f.e.Installed = sealFixture(f.e.Installed)
	f.b.FromPlanSHA256 = f.e.Installed.Digest
	f.e.Generation.ResourceEnvelope = nil
	f.b.GenerationSHA256 = f.e.Generation.SHA256()
	f.a.GenerationSHA256 = f.b.GenerationSHA256
	var e upgradePlanEvidence
	var j upgradeJournalPlan
	if !nextUpgradeFixture(t, f).canonicalRecords(&j, &e) {
		t.Fatal("invalid signed fixture")
	}
	before := upgradeJSON(t, e)
	want := e.Generation
	want.CgroupInode++
	want.HelperSHA256 = f.a.Artifacts.Helper
	want.Artifacts = &f.a.Artifacts
	r := upgradegrant.HeartbeatRegistration{Intent: f.now, TargetHelper: want.HelperSHA256}
	r.Generation = want.SHA256()
	got, err := ins01ForwardRuntimeTarget(e, j, r, want.CgroupInode)
	if err != nil || got.Generation.SHA256() != r.Generation || got.Installed.Agent.SHA256 != want.HelperSHA256 ||
		got.Installed.Digest == e.Installed.Digest || !bytes.Equal(before, upgradeJSON(t, e)) {
		t.Fatal("failed to derive a distinct active target from immutable source evidence", err)
	}
	for _, name := range []string{"prior inode", "generation", "helper", "intent", "grant"} {
		t.Run(name, func(t *testing.T) {
			reg, plan, inode := r, j, want.CgroupInode
			switch name {
			case "prior inode":
				inode = e.Generation.CgroupInode
			case "generation":
				reg.Generation = e.Generation.SHA256()
			case "helper":
				reg.TargetHelper = e.Generation.HelperSHA256
			case "intent":
				reg.Intent = f.a.ExpiresAt
			case "grant":
				plan.Binding.TargetAgentSHA256 = hash(nil)
			}
			if _, err := ins01ForwardRuntimeTarget(e, plan, reg, inode); err != ErrRecoveryRequired {
				t.Fatal("accepted a different transition")
			}
		})
	}
}

func TestINS01ForwardRuntimePair(t *testing.T) {
	env := newUpgradeFixture(t).e.Generation.ResourceEnvelope
	makeSample := func(n uint64, h, node, exe string) (INS01RuntimeSample, runningUpgradeUnits) {
		u := runningUpgradeUnits{bootID: hiBootA, cgroupDevice: 9, cgroupInode: n + 2, supervisorInode: n + 5, nodeInode: n + 6}
		u.process.pid, u.nodeProcess.pid = int(n)+20, int(n)+21
		u.process.digest, u.nodeProcess.digest = exe, exe
		u.helper.MainPID, u.node.MainPID = u.process.pid, u.nodeProcess.pid
		u.helper.invocation, u.node.invocation = strings.Repeat(h, 32), strings.Repeat(node, 32)
		u.helper.started, u.node.started = n+1, n+2
		u.helper.changed, u.node.changed = n+3, n+4
		u.process.start, u.nodeProcess.start = n+3, n+4
		a := INS01RuntimeSample{
			ObservationSHA256: hash([]byte("review")), InstallationSHA256: hash([]byte(node)), ExecutableSHA256: exe,
			GenerationSHA256: hash([]byte(h)), UnitsSHA256: u.stageUnitsDigest(),
			BootID: u.bootID, HelperInvocation: u.helper.invocation, NodeInvocation: u.node.invocation,
			HelperPID: u.process.pid, NodePID: u.nodeProcess.pid, HelperStartTicks: u.process.start, NodeStartTicks: u.nodeProcess.start,
			ObservedUsec: n + 10, CgroupDevice: u.cgroupDevice, Fleet: env.Fleet, HostTotalBytes: env.HostTotalBytes,
		}
		for i, g := range env.Cgroups {
			id := n + uint64(i)
			if i < 2 {
				id = 1 + uint64(i)
			}
			a.Groups[i] = ins01RuntimeGroup(i, g, id, u)
		}
		return a, u
	}
	before, first := makeSample(100, "a", "b", ins01CycleAgent)
	after, last := makeSample(200, "c", "d", ins01LaunchAgent)
	d := &ins01LaunchDraft{source: first, scope: upgradeLaunchScope{observation: before.ObservationSHA256, installation: before.InstallationSHA256}}
	at := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	r := upgradegrant.HeartbeatRegistration{HeartbeatAttempt: upgradegrant.HeartbeatAttempt{
		Node: strings.Repeat("a", 32), Certificate: [32]byte{1}, Sequence: 7, Expires: at.Add(time.Hour),
		Generation: after.GenerationSHA256, Pending: upgradegrant.Pending{Plan: hash([]byte("plan")), Authorization: hash([]byte("auth"))}},
		Intent: at, SourceGeneration: before.GenerationSHA256, TargetHelper: ins01LaunchAgent, TargetManifest: ins01LaunchTarget}
	f := ins01ForwardFleet{before: before}
	if f.hasTarget() {
		t.Fatal("accepted a missing measurement")
	}
	f.confirmed(last, r)
	if !f.hasTarget() || !f.matchesTarget(d, after.InstallationSHA256, after) {
		t.Fatal("lost the independent target measurement")
	}
	replay := f
	replay.confirmed(last, r)
	if replay.hasTarget() {
		t.Fatal("accepted a repeated measurement")
	}
	for name, change := range map[string]func(*INS01RuntimeSample){
		"old plan":       func(x *INS01RuntimeSample) { x.InstallationSHA256 = before.InstallationSHA256 },
		"old binary":     func(x *INS01RuntimeSample) { x.ExecutableSHA256 = before.ExecutableSHA256 },
		"old generation": func(x *INS01RuntimeSample) { x.GenerationSHA256 = before.GenerationSHA256 },
		"old helper":     func(x *INS01RuntimeSample) { x.HelperInvocation = before.HelperInvocation },
		"old node":       func(x *INS01RuntimeSample) { x.NodeInvocation = before.NodeInvocation },
		"wrong node":     func(x *INS01RuntimeSample) { x.NodePID++ },
		"stale groups":   func(x *INS01RuntimeSample) { x.Groups = before.Groups },
		"persistent":     func(x *INS01RuntimeSample) { x.Groups[3].DirectProcs++ },
		"smoke":          func(x *INS01RuntimeSample) { x.Groups[4].ChildGroups++ },
		"supervisor":     func(x *INS01RuntimeSample) { x.Groups[5].SolePID++ },
		"fleet":          func(x *INS01RuntimeSample) { x.Fleet.DiskMiB++ },
		"control":        func(x *INS01RuntimeSample) { x.Groups[6].MemoryMax = "max" },
	} {
		t.Run(name, func(t *testing.T) {
			b := after
			change(&b)
			if f.matchesTarget(d, after.InstallationSHA256, b) {
				t.Fatal("mixed observations accepted")
			}
		})
	}
}
