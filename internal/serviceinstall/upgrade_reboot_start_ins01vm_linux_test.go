//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01reboot && !ins01rollback && !ins01fleet && !ins01crash

package serviceinstall

import (
	"context"
	"testing"
)

func ins01RebootStartFixture(t *testing.T) (upgradeHistoricalProof, upgradeJournalPlan) {
	t.Helper()
	f := newUpgradeFixture(t)
	f.e.Installed.Config.ResourceEnvelope = false
	f.e.Installed = sealFixture(f.e.Installed)
	f.b.FromPlanSHA256 = f.e.Installed.Digest
	f.e.Generation.ResourceEnvelope = nil
	f.b.GenerationSHA256 = f.e.Generation.SHA256()
	f.a.GenerationSHA256 = f.b.GenerationSHA256
	var auth upgradeAuthorization
	if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
		t.Fatal("invalid fixture authority")
	}
	proof, plan := upgradeHistoricalProof{f.e, f.now}, upgradeJournalPlan{1, f.b, auth}
	if !ins01RebootSourceAuthority(proof, plan) {
		t.Fatal("fixture source rejected")
	}
	return proof, plan
}

func TestINS01RebootStartSingleUse(t *testing.T) {
	var input ins01RebootStartInput
	if got, err := startINS01RebootHelper(t.Context(), &input); err != ErrRecoveryRequired || got != nil || !input.used.Load() || input.Why == "" {
		t.Fatal("invalid helper start did not consume the attempt")
	}
	why := input.Why
	if got, err := startINS01RebootHelper(t.Context(), &input); err != ErrRecoveryRequired || got != nil || input.Why != why {
		t.Fatal("helper retry changed the failed attempt")
	}
	var helper ins01RebootHelper
	called := false
	before := func(context.Context, *ins01RebootHelper) error { called = true; return nil }
	await := func(context.Context, string, func(context.Context) error) error { called = true; return nil }
	if got, err := startINS01RebootNode(t.Context(), &helper, before, await); err != ErrRecoveryRequired || got != (runningUpgradeUnits{}) || !helper.nodeUsed.Load() || !helper.failed || called {
		t.Fatal("invalid node start did not fail before the callback")
	}
	if helper.Why != "reboot-node-input" {
		t.Fatalf("node failure phase: %q", helper.Why)
	}
	if got, err := startINS01RebootNode(t.Context(), &helper, before, await); err != ErrRecoveryRequired || got != (runningUpgradeUnits{}) || called {
		t.Fatal("node retry entered the callback")
	}
	if helper.Why != "reboot-node-input" {
		t.Fatal("node retry lost the original failure phase")
	}
	var lost ins01RebootHelper
	if lost.reobserve(t.Context(), runningUpgradeUnits{}) != ErrRecoveryRequired || !lost.failed {
		t.Fatal("failed reobservation was not permanent")
	}
	if lost.Why != "reboot-node-reobserve-match-state" || lost.reobserve(t.Context(), runningUpgradeUnits{}) != ErrRecoveryRequired || lost.Why != "reboot-node-reobserve-match-state" {
		t.Fatal("reobservation lost the original failure phase")
	}
}

func TestINS01RebootStartAuthority(t *testing.T) {
	for _, name := range []string{"source", "signature", "generation", "plan_version", "intent_expired", "target", "forwarding", "resource_envelope", "writes_state", "floor"} {
		t.Run(name, func(t *testing.T) {
			proof, plan := ins01RebootStartFixture(t)
			switch name {
			case "signature":
				plan.Authorization.Signature = ""
			case "generation":
				plan.Binding.GenerationSHA256 = hash([]byte("other"))
			case "plan_version":
				plan.Version++
			case "intent_expired":
				proof.IntentTime = plan.Authorization.Payload.ExpiresAt
			case "target":
				plan.Binding.TargetAgentSHA256 = proof.Generation.HelperSHA256
			case "forwarding":
				proof.Installed.Forwarding = &ForwardingPlan{}
			case "resource_envelope":
				proof.Installed.Config.ResourceEnvelope = true
			case "writes_state":
				proof.Compat.Record.HelperStartWritesState = true
			case "floor":
				proof.DataFloor = "v9.9.9"
			}
			if ins01RebootSourceAuthority(proof, plan) != (name == "source") {
				t.Fatal("incorrect cold-start authority")
			}
		})
	}
}

func ins01RebootSampleFixture(t *testing.T) (*ins01RebootHelper, ins01RebootHelperSample, runningUpgradeUnits) {
	t.Helper()
	proof, plan := ins01RebootStartFixture(t)
	source := upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}
	proc := upgradeHelperProcess{pid: 123, start: 5, executable: source, digest: proof.Generation.HelperSHA256}
	node, active, _ := expectedStoppedUnits(proof.Installed)
	active.MainPID = proc.pid
	unit := upgradeUnitObservation{ServiceState: active, control: helperMemoryCgroup, changed: 120, started: 110, invocation: "0123456789abcdef0123456789abcdef"}
	sample := ins01RebootHelperSample{node: upgradeUnitObservation{ServiceState: node}, helper: unit, process: proc, boot: hiBootB, device: proof.Generation.CgroupDevice, inode: proof.Generation.CgroupInode, totalMemory: proof.Host.MemoryTotalBytes, dataMount: ins01RebootDataMount{100, 4, 101}}
	h := &ins01RebootHelper{proof: proof, plan: plan, boot: hiBootB, source: source, stopped: ins01RebootStopped{node: sample.node, device: sample.device, totalMemory: sample.totalMemory}, holder: proc, invocation: unit.invocation, sample: sample, from: 100, ready: true, nodeFrom: 190, nodeReturned: 210}
	h.nodeUsed.Store(true)
	node.ActiveState, node.SubState, node.MainPID = "active", "running", 124
	u := runningUpgradeUnits{node: upgradeUnitObservation{ServiceState: node, control: nodeMemoryCgroup, changed: 201, started: 200, invocation: "abcdef0123456789abcdef0123456789"}, helper: unit, process: proc,
		nodeProcess: upgradeHelperProcess{pid: 124, start: 8, executable: source, digest: proof.Generation.HelperSHA256}, bootID: hiBootB, cgroupDevice: sample.device, cgroupInode: sample.inode, nodeInode: 80, supervisorInode: 81}
	if !h.matchesHelper(sample, 130) || !h.matchesRunning(u) {
		t.Fatal("valid repeated-number new-boot fixture refused")
	}
	return h, sample, u
}

func TestINS01RebootHelperSample(t *testing.T) {
	for _, name := range []string{"exact", "boot", "node_started", "process", "executable", "candidate", "invocation", "early", "late", "device", "inode", "memory", "mount", "namespace", "missing_mount", "missing_namespace", "active", "group", "failed"} {
		t.Run(name, func(t *testing.T) {
			h, sample, _ := ins01RebootSampleFixture(t)
			switch name {
			case "boot":
				sample.boot = h.proof.Generation.BootID
			case "node_started":
				sample.node.started = 1
			case "process":
				sample.process.start++
			case "executable":
				sample.process.executable.Ino++
			case "candidate":
				sample.process.digest = h.plan.Binding.TargetAgentSHA256
			case "invocation":
				sample.helper.invocation = "abcdef0123456789abcdef0123456789"
			case "early":
				sample.helper.started = h.from - 1
			case "late":
				sample.helper.changed = 131
			case "device":
				sample.device++
			case "inode":
				sample.inode = 0
			case "memory":
				sample.totalMemory++
			case "mount":
				sample.dataMount.id++
			case "namespace":
				sample.dataMount.namespaceInode++
			case "missing_mount":
				sample.dataMount.id = 0
				h.ready = false
			case "missing_namespace":
				sample.dataMount.namespaceDevice = 0
				h.ready = false
			case "active":
				sample.helper.ActiveState = "activating"
			case "group":
				sample.helper.control += "/supervisor"
			case "failed":
				h.failed = true
			}
			if h.matchesHelper(sample, 130) != (name == "exact") {
				t.Fatal("incorrect first-helper sample")
			}
		})
	}
}

func TestINS01RebootStartingInvocation(t *testing.T) {
	h, _, u := ins01RebootSampleFixture(t)
	// Before exec, only the manager's observation is available. It can
	// pin the wait, but must never count as a verified running process.
	first := runningUpgradeUnits{bootID: u.bootID, node: u.node, helper: u.helper}
	if !h.matchesStartup(first) || h.matchesRunning(first) {
		t.Fatal("startup observation must not prove the running process")
	}
	for _, change := range []func(*runningUpgradeUnits){
		func(u *runningUpgradeUnits) { u.node.MainPID = 0 },
		func(u *runningUpgradeUnits) { u.node.MainPID = u.helper.MainPID },
		func(u *runningUpgradeUnits) { u.node.invocation = u.helper.invocation },
		func(u *runningUpgradeUnits) { u.helper.changed++ },
		func(u *runningUpgradeUnits) { u.node.started = h.nodeFrom - 1 },
		func(u *runningUpgradeUnits) { u.node.changed = h.nodeReturned + 1 },
		func(u *runningUpgradeUnits) { u.bootID = h.proof.Generation.BootID },
	} {
		bad := first
		change(&bad)
		if h.matchesStartup(bad) {
			t.Fatal("unbound startup accepted")
		}
	}
}

func TestINS01RebootRunningSample(t *testing.T) {
	for _, name := range []string{"exact", "boot", "helper", "helper_process", "node_pid", "node_start", "node_executable", "candidate", "invocation", "early", "late", "device", "inode", "node_group", "supervisor_group", "forwarding", "active", "control", "unstarted", "failed"} {
		t.Run(name, func(t *testing.T) {
			h, _, u := ins01RebootSampleFixture(t)
			switch name {
			case "boot":
				u.bootID = h.proof.Generation.BootID
			case "helper":
				u.helper.invocation = u.node.invocation
			case "helper_process":
				u.process.start++
			case "node_pid":
				u.nodeProcess.pid++
			case "node_start":
				u.nodeProcess.start = u.process.start
			case "node_executable":
				u.nodeProcess.executable.Ino++
			case "candidate":
				u.nodeProcess.digest = h.plan.Binding.TargetAgentSHA256
			case "invocation":
				u.node.invocation = h.invocation
			case "early":
				u.node.started = h.nodeFrom - 1
			case "late":
				u.node.changed = h.nodeReturned + 1
			case "device":
				u.cgroupDevice++
			case "inode":
				u.cgroupInode++
			case "node_group":
				u.nodeInode = 0
			case "supervisor_group":
				u.supervisorInode = 0
			case "forwarding":
				u.forwarding.changed = 1
			case "active":
				u.node.ActiveState = "failed"
			case "control":
				u.node.control += "/child"
			case "unstarted":
				h.nodeUsed.Store(false)
			case "failed":
				h.failed = true
			}
			if h.matchesRunning(u) != (name == "exact") {
				t.Fatal("incorrect first-node sample")
			}
			if name != "exact" && h.runningMismatch(u) == "unknown" {
				t.Fatal("missing node mismatch diagnostic")
			}
		})
	}
}

func TestINS01RebootMemoryObservation(t *testing.T) {
	h, sample, _ := ins01RebootSampleFixture(t)
	historical := h.proof.Host.MemoryTotalBytes
	sample.totalMemory += 8192
	h.stopped.totalMemory = sample.totalMemory
	if !h.matchesHelper(sample, 130) || h.proof.Host.MemoryTotalBytes != historical {
		t.Fatal("new boot memory must preserve historical authority")
	}
	sample.totalMemory++
	if h.matchesHelper(sample, 130) {
		t.Fatal("memory changed within the recovery boot")
	}
	sample.totalMemory, h.stopped.totalMemory = 0, 0
	if h.matchesHelper(sample, 130) {
		t.Fatal("zero memory")
	}
}
