package machines

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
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
		maintenanceMachine("rebooted", "suspended", false, &NodeMaintenanceCheckpoint{ID: "g", State: "suspended", Stranded: true, sourceBootEnded: true}),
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
	// CKP-109: after a reboot only deletion remains.
	expect("rebooted", []string{ChoiceDelete}, []string{RefuseRAMCheckpointRelocation, RefuseCheckpointIncompatible}, true)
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
	if !slices.IsSorted(plan.Upgrade.Reasons) || len(plan.Upgrade.Blockers) != 10 {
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
	if c := maintenanceCheckpoint("x", "suspended", nil, gen, nil); !c.Stranded || c.Compatibility != nil {
		t.Fatal("unattributed checkpoint treated as resumable")
	}
	if c := maintenanceCheckpoint("x", "suspended", []byte(`{"manifest":{"checkpoint_id":"y","source":{"node_generation_sha256":"d"}}}`), gen, nil); !c.Stranded {
		t.Fatal("receipt for another checkpoint accepted")
	}
	if c := maintenanceCheckpoint("x", "suspended", []byte(`{"manifest":{"checkpoint_id":"x","source":{"node_generation_sha256":"d"},"compatibility":{"host_boot_id":"b"}}}`), gen, nil); c.Stranded || c.Compatibility == nil || c.Compatibility.HostBootID != "b" {
		t.Fatal("matching provenance", c)
	}
	if c := maintenanceCheckpoint("x", "suspended", []byte(`{"manifest":{"checkpoint_id":"x","source":{"node_generation_sha256":"d"}}}`), "e", nil); !c.Stranded {
		t.Fatal("generation drift not stranded")
	}
	// CKP-109: only the node's current accepted qualification proves that
	// the checkpoint's boot (or host) ended; without it nothing is proved.
	receipt := []byte(`{"manifest":{"checkpoint_id":"x","source":{"node_generation_sha256":"d"},"compatibility":{"host_boot_id":"b","host_id":"h"}}}`)
	for _, tc := range []struct {
		name     string
		reported string
		current  *hostruntime.HostGeneration
		ended    bool
	}{
		{"unknown qualification", "e", nil, false},
		{"same boot", "e", &hostruntime.HostGeneration{BootID: "b", MachineIDHash: "h"}, false},
		{"reboot", "e", &hostruntime.HostGeneration{BootID: "c", MachineIDHash: "h"}, true},
		{"other host", "e", &hostruntime.HostGeneration{BootID: "b", MachineIDHash: "i"}, true},
		{"not stranded", "d", &hostruntime.HostGeneration{BootID: "c", MachineIDHash: "h"}, false},
	} {
		if c := maintenanceCheckpoint("x", "suspended", receipt, tc.reported, tc.current); c.sourceBootEnded != tc.ended {
			t.Fatal(tc.name, c.sourceBootEnded)
		}
	}
	if c := maintenanceCheckpoint("x", "suspended", nil, "e", &hostruntime.HostGeneration{BootID: "c", MachineIDHash: "h"}); c.sourceBootEnded {
		t.Fatal("unattributed checkpoint proved rebooted")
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

// OPS-11: a transition_running checkpoint is assessed from its recorded
// facts. Collection and cleanup appear only with a durable exit record; a
// transition whose runtime may still run gets ordinary controls, fencing,
// wait or explicit recovery, and every case blocks the drain and upgrade.
func TestNodeMaintenanceTransitionAssessment(t *testing.T) {
	tr := func(proof string, current, collectable bool) *NodeMaintenanceTransitionCheckpoint {
		return &NodeMaintenanceTransitionCheckpoint{CheckpointID: "t", Count: 1, Current: current, ExitProof: proof, Collectable: collectable}
	}
	self := &NodeMaintenanceCheckpoint{ID: "t", State: "transition_running"}
	successor := func(state string) *NodeMaintenanceCheckpoint {
		return &NodeMaintenanceCheckpoint{ID: "s", State: state}
	}
	machine := func(desired, observed string, current bool, cp *NodeMaintenanceCheckpoint, t *NodeMaintenanceTransitionCheckpoint) NodeMaintenanceMachine {
		return NodeMaintenanceMachine{MachineID: "m", DesiredState: desired, ObservedState: observed, RuntimeCurrent: current, Checkpoint: cp, Transition: t}
	}
	u := RefuseTransitionUncollected
	cases := []struct {
		name     string
		m        NodeMaintenanceMachine
		choices  []string
		refusals []string
	}{
		{"live current runtime", machine("running", "running", true, self, tr("", true, false)), []string{ChoiceSuspendSameHost, ChoiceStop, ChoiceWait}, []string{u}},
		{"live runtime without observation", machine("running", "running", false, self, tr("", true, false)), []string{ChoiceWait, ChoiceVerifiedFencing}, []string{u, RefuseAmbiguousRuntime}},
		{"pending runtime", machine("running", "pending", false, self, tr("", true, false)), []string{ChoiceWait, ChoiceVerifiedFencing}, []string{u, RefuseAmbiguousRuntime}},
		{"stopped unproven", machine("stopped", "stopped", true, self, tr("", true, false)), []string{ChoiceTransitionObservation, ChoiceWait}, []string{u}},
		{"stopping unproven", machine("stopped", "running", true, self, tr("", true, false)), []string{ChoiceSuspendSameHost, ChoiceStop, ChoiceWait}, []string{u}},
		{"stopped, start requested", machine("running", "stopped", true, self, tr("", true, false)), []string{ChoiceExplicitRecovery, ChoiceWait}, []string{u, RefuseRecoveryPending}},
		{"observed exit", machine("running", "running", true, self, tr(TransitionExitOwnershipObservation, true, false)), []string{ChoiceTransitionCleanup, ChoiceWait}, []string{u}},
		{"terminal exit", machine("running", "stopped", false, self, tr(TransitionExitTerminalRecovery, true, false)), []string{ChoiceTransitionCleanup, ChoiceWait}, []string{u}},
		{"collectable suspended", machine("suspended", "suspended", false, successor("suspended"), tr(TransitionExitSuccessorSuspend, true, true)), []string{ChoiceTransitionCollect, ChoiceWait}, []string{u, RefuseRAMCheckpointRelocation}},
		{"collectable resumed", machine("running", "running", true, successor("running"), tr(TransitionExitSuccessorSuspend, false, true)), []string{ChoiceTransitionCollect, ChoiceWait}, []string{u}},
		{"collectable flag without exit proof", machine("running", "running", true, self, tr("", true, true)), []string{ChoiceSuspendSameHost, ChoiceStop, ChoiceWait}, []string{u}},
		{"collectable after an observation", machine("suspended", "suspended", false, successor("suspended"), tr(TransitionExitOwnershipObservation, true, true)), []string{ChoiceTransitionCollect, ChoiceWait}, []string{u, RefuseRAMCheckpointRelocation}},
		{"observed, suspended, not collectable", machine("suspended", "suspended", false, successor("suspended"), tr(TransitionExitOwnershipObservation, true, false)), []string{ChoiceTransitionCleanup, ChoiceWait}, []string{u, RefuseRAMCheckpointRelocation}},
		{"resumed then stopped", machine("stopped", "stopped", true, successor("running"), tr(TransitionExitSuccessorSuspend, false, false)), []string{ChoiceTransitionCleanup, ChoiceWait}, []string{u}},
		{"suspended not collectable", machine("suspended", "suspended", false, successor("suspended"), tr(TransitionExitSuccessorSuspend, true, false)), []string{ChoiceTransitionCleanup, ChoiceWait}, []string{u, RefuseRAMCheckpointRelocation}},
		{"proven, later runtime runs", machine("running", "running", true, successor("running"), tr(TransitionExitSuccessorSuspend, false, false)), []string{ChoiceStop, ChoiceWait}, []string{u}},
		{"proven, later runtime ambiguous", machine("running", "running", false, successor("running"), tr(TransitionExitSuccessorSuspend, false, false)), []string{ChoiceWait, ChoiceVerifiedFencing}, []string{u, RefuseAmbiguousRuntime}},
		{"proven, later start pending", machine("running", "stopped", false, successor("running"), tr(TransitionExitSuccessorSuspend, false, false)), []string{ChoiceExplicitRecovery, ChoiceWait}, []string{u, RefuseRecoveryPending}},
		{"successor in flight", machine("suspended", "running", true, successor("suspending"), tr(TransitionExitSuccessorSuspend, true, true)), []string{ChoiceWait}, []string{u, RefuseCheckpointInProgress}},
		{"successor collecting", machine("running", "running", true, successor("collecting"), tr("", false, false)), []string{ChoiceWait}, []string{u, RefuseCheckpointInProgress}},
		{"unproven, not current", machine("running", "running", true, self, tr("", false, false)), []string{ChoiceExplicitRecovery, ChoiceWait}, []string{u, RefuseRecoveryPending}},
		{"unproven behind successor", machine("suspended", "suspended", false, successor("suspended"), tr("", true, false)), []string{ChoiceExplicitRecovery, ChoiceWait}, []string{u, RefuseRAMCheckpointRelocation, RefuseRecoveryPending}},
		{"unproven current suspended", machine("suspended", "suspended", false, self, tr("", true, false)), []string{ChoiceExplicitRecovery, ChoiceWait}, []string{u, RefuseRecoveryPending}},
		{"several transitions", machine("running", "running", true, self, &NodeMaintenanceTransitionCheckpoint{CheckpointID: "t", Count: 2, Current: true, ExitProof: TransitionExitOwnershipObservation, Collectable: true}), []string{ChoiceExplicitRecovery, ChoiceWait}, []string{u, RefuseRecoveryPending}},
		{"explicit recovery state", machine("running", "recovery_required", false, self, tr(TransitionExitOwnershipObservation, true, false)), []string{ChoiceExplicitRecovery, ChoiceWait}, []string{u, RefuseRecoveryPending}},
		{"no newest checkpoint", machine("running", "running", true, nil, tr(TransitionExitOwnershipObservation, true, false)), []string{ChoiceExplicitRecovery, ChoiceWait}, []string{u, RefuseRecoveryPending}},
	}
	for _, c := range cases {
		plan := NodeMaintenancePlan{Cordoned: true, MaintenanceMode: NodeModeCordoned, HeartbeatCurrent: true, Machines: []NodeMaintenanceMachine{c.m}}
		assessNodeMaintenance(&plan)
		m := plan.Machines[0]
		if !slices.Equal(m.Choices, c.choices) || !slices.Equal(m.Refusals, c.refusals) || !m.BlocksRuntimeDrain || !m.BlocksUpgrade || m.RetainsDisk {
			t.Fatalf("%s: choices=%v refusals=%v drain=%v upgrade=%v disk=%v", c.name, m.Choices, m.Refusals, m.BlocksRuntimeDrain, m.BlocksUpgrade, m.RetainsDisk)
		}
		if plan.RuntimeDrained || plan.Upgrade.Allowed || !slices.Contains(plan.Upgrade.Reasons, RefuseTransitionUncollected) || !slices.Equal(plan.Upgrade.Blockers, []string{"m"}) {
			t.Fatalf("%s: upgrade %+v", c.name, plan.Upgrade)
		}
		// Collection and cleanup never appear without a durable exit record.
		if c.m.Transition.ExitProof == "" && (slices.Contains(m.Choices, ChoiceTransitionCollect) || slices.Contains(m.Choices, ChoiceTransitionCleanup)) {
			t.Fatalf("%s: release offered for a possibly live runtime", c.name)
		}
		if slices.Contains(m.Choices, ChoiceDelete) || slices.Contains(m.Choices, ChoiceSnapshotPublishRestore) {
			t.Fatalf("%s: ordinary delete offered while the transition holds its reservation", c.name)
		}
	}

	// Without transition facts a transition_running checkpoint stays an
	// in-flight operation: wait only.
	plan := NodeMaintenancePlan{Cordoned: true, HeartbeatCurrent: true, Machines: []NodeMaintenanceMachine{maintenanceMachine("m", "running", true, self)}}
	assessNodeMaintenance(&plan)
	if m := plan.Machines[0]; !slices.Equal(m.Choices, []string{ChoiceWait}) || !slices.Equal(m.Refusals, []string{RefuseCheckpointInProgress}) {
		t.Fatal("transition_running without facts", m)
	}
}

// R8 drill 2 (D6): the refusal for a node without a capacity row is typed,
// names its reason and keeps the conflict class, also when wrapped.
func TestNodeMaintenanceRefusalIsTypedConflict(t *testing.T) {
	var e error = fmt.Errorf("maintenance: %w", &NodeMaintenanceRefusal{Reason: NodeCapacityUnset})
	var refusal *NodeMaintenanceRefusal
	if !errors.Is(e, ErrConflict) || errors.Is(e, ErrInvalid) || !errors.As(e, &refusal) || refusal.Reason != "node_capacity_unset" {
		t.Fatal("refusal class or reason", e)
	}
	if refusal.Error() != "node maintenance transition refused: node_capacity_unset" {
		t.Fatal("refusal message", refusal.Error())
	}
}
