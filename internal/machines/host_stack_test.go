package machines

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hoststack"
)

func TestHostStackRefusalIsAConflict(t *testing.T) {
	e := error(&HostStackRefusal{Reason: hoststack.ReasonChanged})
	if !errors.Is(e, ErrConflict) || errors.Is(e, ErrNoCapacity) || !strings.Contains(e.Error(), hoststack.ReasonChanged) {
		t.Fatal(e)
	}
}

func TestMaintenanceHostStackReport(t *testing.T) {
	if maintenanceHostStack(nil) != nil {
		t.Fatal("unreported guard invented")
	}
	h1, h2 := strings.Repeat("1", 64), strings.Repeat("2", 64)
	for raw, want := range map[string]NodeMaintenanceHostStack{
		`{"version":1,"state":"sanctioned","baseline_sha256":"` + h1 + `","current_sha256":"` + h1 + `"}`: {State: "sanctioned", BaselineSHA256: h1, CurrentSHA256: h1},
		`{"version":1,"state":"unbaselined"}`: {State: "unbaselined"},
		`{"version":1,"state":"changed","baseline_sha256":"` + h1 + `","current_sha256":"` + h2 + `","changed_fields":["cpu","kernel"]}`: {State: "changed", BaselineSHA256: h1, CurrentSHA256: h2, ChangedFields: []string{"cpu", "kernel"}, ResumeRefusal: hoststack.ReasonChanged},
		`{"version":1,"state":"unverified","baseline_sha256":"` + h1 + `"}`:                                                              {State: "unverified", BaselineSHA256: h1, ResumeRefusal: hoststack.ReasonUnverified},
		// A stored value that no longer parses is never sanctioned.
		`{"version":1,"state":"sanctioned"}`: {State: "unverified", ResumeRefusal: hoststack.ReasonUnverified},
		`"sanctioned"`:                       {State: "unverified", ResumeRefusal: hoststack.ReasonUnverified},
	} {
		got := maintenanceHostStack([]byte(raw))
		if got == nil || got.State != want.State || got.BaselineSHA256 != want.BaselineSHA256 || got.CurrentSHA256 != want.CurrentSHA256 || got.ResumeRefusal != want.ResumeRefusal || got.ChangedFields == nil || !slices.Equal(got.ChangedFields, append([]string{}, want.ChangedFields...)) {
			t.Fatal(raw, got)
		}
	}
}

func TestNodeMaintenanceHostStackAssessment(t *testing.T) {
	machinesFixture := func() []NodeMaintenanceMachine {
		return []NodeMaintenanceMachine{
			maintenanceMachine("running", "running", true, nil),
			maintenanceMachine("suspended", "suspended", false, &NodeMaintenanceCheckpoint{ID: "a", State: "suspended"}),
			maintenanceMachine("retryable", "suspended", false, &NodeMaintenanceCheckpoint{ID: "b", State: "resume_retryable"}),
			maintenanceMachine("stranded", "suspended", false, &NodeMaintenanceCheckpoint{ID: "c", State: "suspended", Stranded: true}),
			maintenanceMachine("rebooted", "suspended", false, &NodeMaintenanceCheckpoint{ID: "g", State: "suspended", Stranded: true, sourceBootEnded: true}),
			maintenanceMachine("resuming", "resuming", false, &NodeMaintenanceCheckpoint{ID: "d", State: "resuming"}),
			maintenanceMachine("discovering", "running", false, &NodeMaintenanceCheckpoint{ID: "e", State: "discovering"}),
			maintenanceMachine("refused", "resume_refused", false, &NodeMaintenanceCheckpoint{ID: "f", State: "suspended"}),
			maintenanceMachine("stopped", "stopped", true, nil),
		}
	}
	for _, reason := range []string{hoststack.ReasonChanged, hoststack.ReasonUnverified} {
		plan := NodeMaintenancePlan{Cordoned: true, MaintenanceMode: NodeModeDraining, HeartbeatCurrent: true, HostStack: &NodeMaintenanceHostStack{State: "changed", ResumeRefusal: reason}, Machines: machinesFixture()}
		assessNodeMaintenance(&plan)
		by := map[string]NodeMaintenanceMachine{}
		for _, m := range plan.Machines {
			by[m.MachineID] = m
		}
		expect := func(id string, choices, refusals []string) {
			t.Helper()
			if m := by[id]; !slices.Equal(m.Choices, choices) || !slices.Equal(m.Refusals, refusals) {
				t.Fatalf("%s %s: choices=%v refusals=%v", reason, id, m.Choices, m.Refusals)
			}
		}
		// A held suspended checkpoint is never offered a same-host resume;
		// cold restart (explicit recovery), delete, or waiting for the
		// sanctioned stack are the choices.
		expect("suspended", []string{ChoiceExplicitRecovery, ChoiceDelete, ChoiceWait}, []string{RefuseRAMCheckpointRelocation, reason})
		expect("retryable", []string{ChoiceExplicitRecovery, ChoiceDelete, ChoiceWait}, []string{RefuseRAMCheckpointRelocation, reason})
		expect("stranded", []string{ChoiceExplicitRecovery, ChoiceDelete, ChoiceWait}, []string{RefuseRAMCheckpointRelocation, reason, RefuseCheckpointIncompatible})
		// CKP-109: after a reboot restoring the stack cannot help either.
		expect("rebooted", []string{ChoiceDelete}, []string{RefuseRAMCheckpointRelocation, reason, RefuseCheckpointIncompatible})
		expect("resuming", []string{ChoiceWait}, []string{RefuseCheckpointInProgress, reason})
		// A running machine keeps running but is not offered a suspension:
		// a new RAM checkpoint on this stack would be held too.
		expect("running", []string{ChoiceStop, ChoiceWait}, []string{})
		// Other machines are not affected by the guard.
		expect("discovering", []string{ChoiceWait}, []string{RefuseCheckpointInProgress})
		expect("refused", []string{ChoiceExplicitRecovery, ChoiceWait}, []string{RefuseRAMCheckpointRelocation, RefuseRecoveryPending})
		expect("stopped", []string{ChoiceSnapshotPublishRestore, ChoiceDelete, ChoiceWait}, []string{})
		h := plan.HostStack
		if !slices.Equal(h.AffectedMachines, []string{"suspended", "retryable", "stranded", "rebooted", "resuming"}) || !slices.Equal(h.Choices, []string{HostStackChoiceRestore, HostStackChoiceDrain, HostStackChoiceDisarm, HostStackChoiceColdRestart, HostStackChoiceRequalify}) {
			t.Fatal("node host stack", reason, h)
		}
		// Held machines carry the reason into the upgrade preflight; the
		// guard itself adds none (see the drained node below).
		if !slices.Contains(plan.Upgrade.Reasons, reason) || !slices.Contains(plan.Upgrade.Reasons, UpgradeNodeDraining) {
			t.Fatal("upgrade reasons", plan.Upgrade.Reasons)
		}
		// Re-assessment is idempotent.
		assessNodeMaintenance(&plan)
		if len(plan.HostStack.AffectedMachines) != 5 || len(plan.HostStack.Choices) != 5 {
			t.Fatal("re-assessment accumulated", plan.HostStack)
		}
	}
	// Nothing held: no cold restart is offered.
	plan := NodeMaintenancePlan{Cordoned: true, MaintenanceMode: NodeModeCordoned, HeartbeatCurrent: true, HostStack: &NodeMaintenanceHostStack{State: "changed", ResumeRefusal: hoststack.ReasonChanged}, Machines: []NodeMaintenanceMachine{maintenanceMachine("stopped", "stopped", true, nil)}}
	assessNodeMaintenance(&plan)
	if !slices.Equal(plan.HostStack.Choices, []string{HostStackChoiceRestore, HostStackChoiceDrain, HostStackChoiceDisarm, HostStackChoiceRequalify}) || len(plan.HostStack.AffectedMachines) != 0 || !plan.Upgrade.Allowed {
		t.Fatal("drained node", plan.HostStack, plan.Upgrade)
	}
	// A sanctioned or unbaselined guard changes nothing.
	for _, state := range []string{"sanctioned", "unbaselined"} {
		plan = NodeMaintenancePlan{HeartbeatCurrent: true, HostStack: &NodeMaintenanceHostStack{State: state}, Machines: machinesFixture()}
		assessNodeMaintenance(&plan)
		without := NodeMaintenancePlan{HeartbeatCurrent: true, Machines: machinesFixture()}
		assessNodeMaintenance(&without)
		for i := range plan.Machines {
			if !slices.Equal(plan.Machines[i].Choices, without.Machines[i].Choices) || !slices.Equal(plan.Machines[i].Refusals, without.Machines[i].Refusals) {
				t.Fatal("admissible guard changed the plan", state, plan.Machines[i])
			}
		}
		if len(plan.HostStack.Choices) != 0 || len(plan.HostStack.AffectedMachines) != 0 || plan.HostStack.Choices == nil {
			t.Fatal("admissible guard offered choices", state, plan.HostStack)
		}
	}
}
