package serviceinstall

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type verifyRebootRunningFixture struct {
	proof      upgradeHistoricalProof
	plan       upgradeJournalPlan
	receipt    upgradegrant.RebootRollbackReceipt
	preflight  string
	source     upgradeJournalStamp
	units      runningUpgradeUnits
	generation hostruntime.GenerationObservation
	mount      rebootDataMount
}

func newVerifyRebootRunningFixture(t *testing.T) verifyRebootRunningFixture {
	t.Helper()
	f := newUpgradeFixture(t)
	f.e.Installed.Config.ResourceEnvelope = false
	f.e.Installed.Config.Installer.EnableService = false
	f.e.Installed = sealFixture(f.e.Installed)
	f.b.FromPlanSHA256 = f.e.Installed.Digest
	f.e.Generation.ResourceEnvelope = nil
	f.e.Generation.WorkspaceDevice, f.e.Generation.WorkspaceFilesystemUUID = 7, hiUUIDA
	h := &f.e.Host
	h.Artifacts = slices.Clone(h.Artifacts)
	h.CPUVirtualization, h.KVMAccessible, h.ClockSynchronized, h.Systemd = true, true, true, true
	h.CgroupControllers = []string{"memory", "pids", "cpu"}
	h.OSID, h.OSVersion, h.Kernel, h.Filesystem = "ubuntu", "24.04", f.e.Generation.Kernel, "xfs"
	h.MemoryAvailableBytes, h.DiskAvailableBytes = f.e.Installed.Config.Installer.MinMemoryBytes, f.e.Installed.Config.Installer.MinDiskBytes
	cfg := f.e.Installed.Config.Installer
	// installedPreflight rewrites artifact paths. Keep the original plan
	// intact for the later historical authorization and policy checks.
	cfg.Artifacts = slices.Clone(cfg.Artifacts)
	raw, err := installedPreflight(f.e.Installed, cfg)
	journalOK(t, err)
	journalOK(t, decode(raw, &cfg))
	observed := *h
	observed.Artifacts = slices.Clone(h.Artifacts)
	observed.Artifacts[0].Path = installer.SelfNodeAgentPath(f.e.Installed.Agent.SHA256)
	f.e.Generation.PreflightPolicySHA256, err = installer.PreflightPolicyDigest(cfg, observed, f.e.Installed.Agent.SHA256)
	journalOK(t, err)
	f.b.GenerationSHA256 = f.e.Generation.SHA256()
	f.a.GenerationSHA256 = f.b.GenerationSHA256
	var auth upgradeAuthorization
	if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
		t.Fatal("fixture authority")
	}
	proof, plan := upgradeHistoricalProof{f.e, f.now}, upgradeJournalPlan{1, f.b, auth}
	g := proof.Generation
	g.BootID, g.CgroupDevice, g.CgroupInode = hiBootB, 10, 43
	observed.MountID = "123"
	g.PreflightPolicySHA256, err = installer.PreflightPolicyDigest(cfg, observed, proof.Installed.Agent.SHA256)
	journalOK(t, err)
	current := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", RestrictedNetwork: true, Generation: g, SHA256: g.SHA256()}
	source := upgradeJournalStamp{Dev: 1, Ino: 5, Size: installedUpgradeAgentSize(proof.Installed)}
	node, helper, _ := expectedStoppedUnits(proof.Installed)
	node.MainPID, node.ActiveState, node.SubState = 124, "active", "running"
	helper.MainPID = 123
	units := runningUpgradeUnits{
		node:        upgradeUnitObservation{ServiceState: node, control: nodeMemoryCgroup, changed: 21, started: 20, invocation: strings.Repeat("5", 32)},
		helper:      upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, changed: 11, started: 10, invocation: strings.Repeat("4", 32)},
		process:     upgradeHelperProcess{pid: helper.MainPID, start: 5, executable: source, digest: proof.Installed.Agent.SHA256},
		nodeProcess: upgradeHelperProcess{pid: node.MainPID, start: 8, executable: source, digest: proof.Installed.Agent.SHA256},
		bootID:      hiBootB, cgroupDevice: g.CgroupDevice, cgroupInode: g.CgroupInode, nodeInode: 80, supervisorInode: 81,
	}
	binding := upgradegrant.ReplayBinding{FromReceiptSHA256: proof.HeadReceiptSHA256, PlanSHA256: hash(upgradeJSON(t, plan)), AuthorizationSHA256: plan.Binding.AuthorizationSHA256}
	stages := append(upgradegrant.CompletedStages()[:7], "rollback_intent")
	evidence := upgradegrant.Completion{Version: 1, Class: "ii", Ready: "not_claimed",
		FromManifestSHA256: hash([]byte("source signed manifest")), ToManifestSHA256: plan.Binding.ManifestSHA256,
		FromGenerationSHA256: proof.Generation.SHA256(), ToGenerationSHA256: current.SHA256,
		Files: []upgradegrant.ReceiptFile{
			{Path: configRoot + "/preflight.json", SHA256: hash([]byte("preflight")), Device: 1, Inode: 1, Mode: 0600},
			{Path: unitPath(helperUnitName), SHA256: hash([]byte("helper unit")), Device: 1, Inode: 2, Mode: 0644},
			{Path: unitPath(nodeUnitName), SHA256: hash([]byte("node unit")), Device: 1, Inode: 3, Mode: 0644},
			{Path: releaseRoot + "/releases/" + plan.Binding.TargetAgentSHA256 + "/node-agent", SHA256: plan.Binding.TargetAgentSHA256, Device: 1, Inode: 4, Mode: 0555},
		},
	}
	previous := binding.PlanSHA256
	for i, stage := range stages {
		evidence.StageTimes = append(evidence.StageTimes, f.now.Add(time.Duration(i)*time.Second))
		previous = hash(upgradeJSON(t, upgradeJournalStage{Stage: stage, Binding: binding, PreviousSHA256: previous}))
	}
	receipt := upgradegrant.RebootRollbackReceipt{
		RollbackReceipt: upgradegrant.RollbackReceipt{UnverifiedReceipt: upgradegrant.UnverifiedReceipt{Binding: binding, Stages: stages, LastStageSHA256: previous, Outcome: "rolled_back", Evidence: evidence}, RestoredCgroupInode: units.cgroupInode, VerifiedAt: f.now.Add(9 * time.Second)},
		RebootVersion:   1, PreviousBootID: proof.Generation.BootID, BootID: units.bootID,
		CheckpointSHA256: hash([]byte("checkpoint")), DecisionSHA256: hash([]byte("decision")), QualificationSHA256: hash([]byte("qualification")),
		HelperInvocation: units.helper.invocation, NodeInvocation: units.node.invocation, HeartbeatSequence: 11, RecoveredAt: f.now.Add(6 * time.Second),
	}
	mount := rebootDataMount{123, 4, 101}
	if !receipt.Valid() {
		t.Fatal("invalid receipt fixture")
	}
	if !rebootRunningMatches(units, proof.Installed, receipt, source) {
		t.Fatal("invalid service fixture")
	}
	if err := compareRebootGenerationAtMount(proof, plan, current, units.bootID, units.cgroupDevice, units.cgroupInode, string(raw), mount.id); err != nil {
		t.Fatal("invalid restored generation fixture", err)
	}
	return verifyRebootRunningFixture{proof, plan, receipt, string(raw), source, units, current, mount}
}

func TestVerifyRebootRunning(t *testing.T) {
	for _, fault := range []string{
		"accepted", "nil-guard", "guard", "canceled", "disabled", "late-disabled", "late-guard", "process-exit", "observe", "late-observe",
		"boot", "helper-invocation", "node-invocation", "same-pid", "source-executable", "node-executable", "source-size", "candidate-helper", "candidate-node",
		"inactive", "enabled", "drop-in", "node-cgroup", "cgroup-inode", "cgroup-device", "missing-supervisor", "process-drift",
		"mount", "missing-mount", "mount-drift", "namespace-drift", "probe", "late-probe", "generation", "late-generation", "unrestricted", "policy", "preflight", "authority", "receipt", "plan",
	} {
		t.Run(fault, func(t *testing.T) {
			f := newVerifyRebootRunningFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			observations, probes, mounts, disabled, holds := 0, 0, 0, 0, 0
			inside, lost := false, fault == "guard"
			switch fault {
			case "canceled":
				cancel()
			case "source-size":
				f.source.Size++
			case "preflight":
				f.preflight = "{}"
			case "authority":
				f.plan.Authorization.Signature = ""
				f.receipt.Binding.PlanSHA256 = hash(upgradeJSON(t, f.plan))
				previous := f.receipt.Binding.PlanSHA256
				for _, stage := range f.receipt.Stages {
					previous = hash(upgradeJSON(t, upgradeJournalStage{Stage: stage, Binding: f.receipt.Binding, PreviousSHA256: previous}))
				}
				f.receipt.LastStageSHA256 = previous
			case "policy":
				f.generation.Generation.PreflightPolicySHA256 = f.proof.Generation.PreflightPolicySHA256
				f.generation.SHA256 = f.generation.Generation.SHA256()
				f.receipt.Evidence.ToGenerationSHA256 = f.generation.SHA256
			case "receipt":
				f.receipt.RebootVersion++
			case "plan":
				f.receipt.Binding.PlanSHA256 = hash([]byte("another plan"))
			}
			inputs := func() []byte {
				return upgradeJSON(t, []any{f.proof, f.plan, f.receipt, f.preflight, f.source, f.generation})
			}
			before := inputs()
			guard := func(step context.Context) error {
				if lost || upgradeReviewExpired(step) {
					return ErrRecoveryRequired
				}
				return nil
			}
			if fault == "nil-guard" {
				guard = nil
			}
			r := rebootRunningReader{
				disabled: func(context.Context) error {
					disabled++
					if fault == "disabled" || fault == "late-disabled" && disabled == 2 {
						return ErrRecoveryRequired
					}
					if disabled == 2 && !inside {
						t.Fatal("final disabled check escaped process pins")
					}
					return nil
				},
				processes: func(step context.Context, node, helper int, read func() (runningUpgradeUnits, error)) (runningUpgradeUnits, error) {
					holds++
					if holds != 1 || node != f.units.node.MainPID || helper != f.units.helper.MainPID {
						t.Fatal("wrong process pins")
					}
					inside = true
					defer func() { inside = false }()
					u, err := read()
					if fault == "process-exit" {
						return runningUpgradeUnits{}, ErrRecoveryRequired
					}
					return u, err
				},
				mount: func(step context.Context, process upgradeHelperProcess, installed Plan, boot string) (rebootDataMount, error) {
					mounts++
					if !inside || process != f.units.process || installed.Digest != f.proof.Installed.Digest || boot != f.receipt.BootID {
						t.Fatal("unbound mount read")
					}
					m := f.mount
					if fault == "mount" {
						return m, ErrRecoveryRequired
					}
					if fault == "missing-mount" {
						m.id = 0
					}
					if fault == "mount-drift" && mounts == 4 {
						m.id++
					}
					if fault == "namespace-drift" && mounts == 3 {
						m.namespaceInode++
					}
					return m, nil
				},
				live: runningReportReview{
					observe: func(step context.Context, installed Plan, digest string) (runningUpgradeUnits, error) {
						observations++
						if digest != f.proof.Installed.Agent.SHA256 || installed.Digest != f.proof.Installed.Digest || observations > 1 && !inside {
							t.Fatal("unbound service read")
						}
						u := f.units
						if fault == "observe" || fault == "late-observe" && observations == 5 {
							return u, ErrRecoveryRequired
						}
						switch fault {
						case "boot":
							u.bootID = f.proof.Generation.BootID
						case "helper-invocation":
							u.helper.invocation = strings.Repeat("6", 32)
						case "node-invocation":
							u.node.invocation = strings.Repeat("6", 32)
						case "same-pid":
							u.node.MainPID, u.nodeProcess.pid = u.helper.MainPID, u.helper.MainPID
						case "source-executable":
							u.process.executable.Ino++
						case "node-executable":
							u.nodeProcess.executable.Ino++
						case "candidate-helper":
							u.process.digest = f.plan.Binding.TargetAgentSHA256
						case "candidate-node":
							u.nodeProcess.digest = f.plan.Binding.TargetAgentSHA256
						case "inactive":
							u.node.ActiveState = "inactive"
						case "enabled":
							u.helper.UnitFileState = "enabled"
						case "drop-in":
							u.node.DropInPaths = "/override.conf"
						case "node-cgroup":
							u.node.control += "-other"
						case "cgroup-inode":
							u.cgroupInode++
						case "cgroup-device":
							u.cgroupDevice++
						case "missing-supervisor":
							u.supervisorInode = 0
						case "process-drift":
							if observations == 5 {
								u.nodeProcess.start++
							}
						}
						return u, nil
					},
					generation: func(step context.Context, pid int) (hostruntime.GenerationObservation, error) {
						probes++
						if !inside || pid != f.units.process.pid {
							t.Fatal("unbound generation")
						}
						g := f.generation
						if fault == "probe" || fault == "late-probe" && probes == 2 {
							return g, ErrRecoveryRequired
						}
						if fault == "generation" || fault == "late-generation" && probes == 2 {
							g.Generation.Kernel += "-changed"
						}
						if fault == "policy" {
							g.Generation.PreflightPolicySHA256 = f.proof.Generation.PreflightPolicySHA256
						}
						if fault == "unrestricted" {
							g.RestrictedNetwork = false
						}
						if fault == "late-guard" && probes == 2 {
							lost = true
						}
						g.SHA256 = g.Generation.SHA256()
						return g, nil
					},
				},
			}
			err := r.verify(ctx, f.proof, f.plan, f.receipt, f.preflight, f.source, guard)
			if (err == nil) != (fault == "accepted") {
				t.Fatalf("verification = %v", err)
			}
			if fault == "accepted" && (observations != 5 || probes != 2 || mounts != 4 || disabled != 2 || holds != 1) {
				t.Fatal("incomplete independent readback", observations, probes, mounts, disabled, holds)
			}
			if !bytes.Equal(before, inputs()) {
				t.Fatal("verification changed inputs")
			}
		})
	}
}
