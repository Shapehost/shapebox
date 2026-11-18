package machines

import (
	"slices"
	"testing"
)

func maintenanceMachine(id, observed string, current bool, cp *NodeMaintenanceCheckpoint) NodeMaintenanceMachine {
	return NodeMaintenanceMachine{MachineID: id, ObservedState: observed, RuntimeCurrent: current, Checkpoint: cp}
}

func TestNodeMaintenanceAssessmentSafetyRules(t *testing.T) {
	plan := NodeMaintenancePlan{Cordoned: false, HeartbeatCurrent: true, Machines: []NodeMaintenanceMachine{
		maintenanceMachine("running", "running", true, nil),
		maintenanceMachine("ambiguous", "running", false, nil),
		maintenanceMachine("suspended", "suspended", false, &NodeMaintenanceCheckpoint{ID: "a", State: "suspended"}),
		maintenanceMachine("stranded", "suspended", false, &NodeMaintenanceCheckpoint{ID: "b", State: "suspended", Stranded: true}),
		maintenanceMachine("resuming", "resuming", false, &NodeMaintenanceCheckpoint{ID: "c", State: "resuming"}),
		maintenanceMachine("restored", "running", true, &NodeMaintenanceCheckpoint{ID: "d", State: "running"}),
		maintenanceMachine("stopped", "stopped", true, nil),
		maintenanceMachine("refused", "resume_refused", false, nil),
		maintenanceMachine("retryable", "suspended", false, &NodeMaintenanceCheckpoint{ID: "e", State: "resume_retryable"}),
		maintenanceMachine("refused-checkpoint", "resume_refused", false, &NodeMaintenanceCheckpoint{ID: "f", State: "suspended"}),
	}}
	assessNodeMaintenance(&plan)
	by := map[string]NodeMaintenanceMachine{}
	for _, m := range plan.Machines {
		by[m.MachineID] = m
	}
	expect := func(id string, choices, refusals []string, blocks bool) {
		t.Helper()
		m := by[id]
		if !slices.Equal(m.Choices, choices) || !slices.Equal(m.Refusals, refusals) || m.BlocksUpgrade != blocks || m.BlocksRuntimeDrain != blocks {
			t.Fatalf("%s: choices=%v refusals=%v blocks=%v", id, m.Choices, m.Refusals, m.BlocksUpgrade)
		}
	}
	expect("running", []string{ChoiceStop, ChoiceSuspendSameHost, ChoiceWait}, []string{}, true)
	expect("ambiguous", []string{ChoiceWait, ChoiceVerifiedFencing}, []string{RefuseAmbiguousRuntime}, true)
	expect("suspended", []string{ChoiceResumeSameHostThenStop, ChoiceWait}, []string{RefuseRAMCheckpointRelocation}, true)
	expect("stranded", []string{ChoiceExplicitRecovery, ChoiceDelete}, []string{RefuseRAMCheckpointRelocation, RefuseCheckpointIncompatible}, true)
	expect("resuming", []string{ChoiceWait}, []string{RefuseCheckpointInProgress}, true)
	expect("restored", []string{ChoiceStop, ChoiceSuspendSameHost, ChoiceWait}, []string{}, true)
	expect("stopped", []string{ChoiceSnapshotPublishRestore, ChoiceDelete, ChoiceWait}, []string{}, false)
	expect("refused", []string{ChoiceExplicitRecovery, ChoiceWait}, []string{RefuseRecoveryPending}, true)
	expect("retryable", []string{ChoiceResumeSameHostThenStop, ChoiceWait}, []string{RefuseRAMCheckpointRelocation}, true)
	expect("refused-checkpoint", []string{ChoiceExplicitRecovery, ChoiceWait}, []string{RefuseRAMCheckpointRelocation, RefuseRecoveryPending}, true)
	if plan.RuntimeDrained || plan.RetainedDisks != 1 || plan.Upgrade.Allowed {
		t.Fatal("drain/upgrade summary", plan.RuntimeDrained, plan.RetainedDisks, plan.Upgrade)
	}
	for _, reason := range []string{"node_not_cordoned", "runtime_not_drained", RefuseAmbiguousRuntime, RefuseRAMCheckpointRelocation, RefuseCheckpointIncompatible, RefuseCheckpointInProgress, RefuseRecoveryPending} {
		if !slices.Contains(plan.Upgrade.Reasons, reason) {
			t.Fatal("missing upgrade reason", reason, plan.Upgrade.Reasons)
		}
	}
	if !slices.IsSorted(plan.Upgrade.Reasons) || len(plan.Upgrade.Blockers) != 9 {
		t.Fatal("blockers", plan.Upgrade)
	}

	// No RAM checkpoint is ever offered a move to another host, even when
	// every other condition is satisfied.
	for _, m := range plan.Machines {
		if slices.Contains(m.Choices, "suspend_and_move") || (m.Checkpoint != nil && m.Checkpoint.State == "suspended" && !slices.Contains(m.Refusals, RefuseRAMCheckpointRelocation)) {
			t.Fatal("RAM checkpoint relocation offered", m.MachineID)
		}
	}

	cordoned := NodeMaintenancePlan{Cordoned: true, HeartbeatCurrent: true, Machines: []NodeMaintenanceMachine{maintenanceMachine("suspended", "suspended", false, &NodeMaintenanceCheckpoint{ID: "a", State: "suspended"})}}
	assessNodeMaintenance(&cordoned)
	if !slices.Contains(cordoned.Machines[0].Refusals, RefuseResumeWhileCordoned) {
		t.Fatal("cordon/resume interaction hidden", cordoned.Machines[0].Refusals)
	}

	// Draining keeps same-host resume available, so the plan offers it
	// without the cordon refusal, but an upgrade still needs a full cordon.
	draining := NodeMaintenancePlan{Cordoned: true, MaintenanceMode: NodeModeDraining, HeartbeatCurrent: true, Machines: []NodeMaintenanceMachine{maintenanceMachine("suspended", "suspended", false, &NodeMaintenanceCheckpoint{ID: "a", State: "suspended"})}}
	assessNodeMaintenance(&draining)
	if dm := draining.Machines[0]; slices.Contains(dm.Refusals, RefuseResumeWhileCordoned) || !slices.Equal(dm.Choices, []string{ChoiceResumeSameHostThenStop, ChoiceWait}) || !slices.Contains(dm.Refusals, RefuseRAMCheckpointRelocation) || !dm.BlocksUpgrade {
		t.Fatal("draining assessment", dm)
	}
	if draining.Upgrade.Allowed || !slices.Contains(draining.Upgrade.Reasons, UpgradeNodeDraining) || slices.Contains(draining.Upgrade.Reasons, UpgradeNodeNotCordoned) {
		t.Fatal("draining upgrade preflight", draining.Upgrade)
	}
	settled := NodeMaintenancePlan{Cordoned: true, MaintenanceMode: NodeModeDraining, HeartbeatCurrent: true, Machines: []NodeMaintenanceMachine{maintenanceMachine("stopped", "stopped", true, nil)}}
	assessNodeMaintenance(&settled)
	if !settled.RuntimeDrained || settled.Upgrade.Allowed || !slices.Equal(settled.Upgrade.Reasons, []string{UpgradeNodeDraining}) {
		t.Fatal("drained but draining node cleared upgrade", settled.Upgrade)
	}

	drained := NodeMaintenancePlan{Cordoned: true, HeartbeatCurrent: true, Machines: []NodeMaintenanceMachine{maintenanceMachine("stopped", "stopped", true, nil)}}
	assessNodeMaintenance(&drained)
	if !drained.RuntimeDrained || !drained.Upgrade.Allowed || len(drained.Upgrade.Reasons) != 0 || drained.RetainedDisks != 1 {
		t.Fatal("drained node", drained.Upgrade)
	}
	drained.HeartbeatCurrent = false
	assessNodeMaintenance(&drained)
	if drained.Upgrade.Allowed || !slices.Contains(drained.Upgrade.Reasons, "node_heartbeat_not_current") {
		t.Fatal("stale heartbeat cleared upgrade", drained.Upgrade)
	}
	empty := NodeMaintenancePlan{Cordoned: true, HeartbeatCurrent: true}
	assessNodeMaintenance(&empty)
	if empty.Machines == nil || !empty.Upgrade.Allowed {
		t.Fatal("empty node")
	}
}

func TestMaintenanceCheckpointProvenance(t *testing.T) {
	gen := "d"
	if c := maintenanceCheckpoint("x", "suspended", nil, gen); !c.Stranded || c.Compatibility != nil {
		t.Fatal("unattributed checkpoint treated as resumable")
	}
	if c := maintenanceCheckpoint("x", "suspended", []byte(`{"manifest":{"checkpoint_id":"y","source":{"node_generation_sha256":"d"}}}`), gen); !c.Stranded {
		t.Fatal("receipt for another checkpoint accepted")
	}
	if c := maintenanceCheckpoint("x", "suspended", []byte(`{"manifest":{"checkpoint_id":"x","source":{"node_generation_sha256":"d"},"compatibility":{"host_boot_id":"b"}}}`), gen); c.Stranded || c.Compatibility == nil || c.Compatibility.HostBootID != "b" {
		t.Fatal("matching provenance", c)
	}
	if c := maintenanceCheckpoint("x", "suspended", []byte(`{"manifest":{"checkpoint_id":"x","source":{"node_generation_sha256":"d"}}}`), "e"); !c.Stranded {
		t.Fatal("generation drift not stranded")
	}
}

func TestNodeMaintenanceTransitionsAreTyped(t *testing.T) {
	for _, ok := range []NodeMaintenanceTransition{{"active", "draining"}, {"active", "cordoned"}, {"draining", "cordoned"}, {"cordoned", "draining"}} {
		if !ValidNodeMaintenanceTransition(ok) {
			t.Fatal("valid transition refused", ok)
		}
	}
	// Leaving maintenance needs current capacity evidence, so it is never a
	// typed transition; unknown, self and unconfigured origins are refused.
	for _, bad := range []NodeMaintenanceTransition{{"draining", "active"}, {"cordoned", "active"}, {"active", "active"}, {"draining", "draining"}, {"unconfigured", "draining"}, {"", "cordoned"}, {"active", "Draining"}, {"active", "drain"}} {
		if ValidNodeMaintenanceTransition(bad) {
			t.Fatal("invalid transition accepted", bad)
		}
	}
	if nodeMode(false, false) != NodeModeActive || nodeMode(true, true) != NodeModeDraining || nodeMode(true, false) != NodeModeCordoned || nodeMode(false, true) != NodeModeActive {
		t.Fatal("mode mapping")
	}
}
