package serviceinstall

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestHelperStop(t *testing.T) {
	const boot = "01234567-89ab-cdef-0123-456789abcdef"
	const from uint64 = 10_000_000
	for _, name := range []string{
		"stable", "unmanaged", "boot", "original", "active_node", "before_error", "before_drift",
		"canceled", "authority", "clock_error", "clock_zero", "stop_error", "stop_cancel", "late_authority",
		"after_error", "after_boot", "node_transition", "forwarding_transition", "helper_early", "helper_future",
		"clock_backwards", "stop_deadline", "root_missing", "slice_missing", "group_drift", "unit_drift", "record_error",
		"record_cancel", "record_drift", "late_cancel", "late_drift",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if name == "canceled" {
				cancel()
			}
			var installed Plan
			installed.Agent.SHA256 = hash([]byte("original helper"))
			if name != "unmanaged" {
				installed.Config.ManagedIPv4Forwarding = true
				installed.Forwarding = &ForwardingPlan{}
			}
			original := upgradeHelperProcess{pid: 41, start: 17, digest: installed.Agent.SHA256, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}}
			node, helper, forwarding := expectedStoppedUnits(installed)
			helper.MainPID = original.pid
			before := stoppedUpgradeUnits{
				node:    upgradeUnitObservation{ServiceState: node, changed: from - 80},
				helper:  upgradeUnitObservation{ServiceState: helper, changed: from - 100, control: helperMemoryCgroup},
				process: original, bootID: boot,
			}
			if installed.Forwarding != nil {
				before.forwarding = upgradeUnitObservation{ServiceState: forwarding, changed: from - 200}
			}
			after := stoppedGroupSample{
				units:  rollbackUnits{bootID: boot, nodeChanged: before.node.changed, helperChanged: from + 10, forwardingChanged: before.forwarding.changed},
				groups: [5]uint64{1, 2},
			}
			switch name {
			case "boot":
				before.bootID = ""
			case "original":
				before.process.executable.Ino++
			case "active_node":
				before.node.ActiveState = "active"
			case "after_boot":
				after.units.bootID = ""
			case "node_transition":
				after.units.nodeChanged++
			case "forwarding_transition":
				after.units.forwardingChanged++
			case "helper_early":
				after.units.helperChanged = from - 1
			case "helper_future":
				after.units.helperChanged = from + 21
			case "root_missing":
				after.groups[0] = 0
			case "slice_missing":
				after.groups[1] = 0
			}
			fail := errors.New("injected helper stop failure")
			var reads, clocks, stops, samples, records int
			var recorded bool
			h := helperStop{
				before: func(context.Context) (stoppedUpgradeUnits, error) {
					reads++
					if stops != 0 || reads > 2 {
						t.Fatal("unexpected running observation")
					}
					if name == "before_error" {
						return stoppedUpgradeUnits{}, fail
					}
					o := before
					if reads == 2 && name == "before_drift" {
						o.helper.changed++
					}
					return o, nil
				},
				check: func(context.Context) error {
					if name == "authority" || name == "late_authority" && stops != 0 {
						return fail
					}
					return nil
				},
				clock: func() (uint64, error) {
					clocks++
					if name == "clock_error" {
						return 0, fail
					}
					if name == "clock_zero" {
						return 0, nil
					}
					if clocks == 1 {
						return from, nil
					}
					if name == "clock_backwards" {
						return from - 1, nil
					}
					if name == "stop_deadline" {
						return from + 40_000_000, nil
					}
					return from + 20, nil
				},
				stop: func(step context.Context) error {
					if deadline, ok := step.Deadline(); !ok || time.Until(deadline) > 40*time.Second {
						t.Fatal("unbounded helper stop")
					}
					stops++
					if reads != 2 || clocks != 1 || stops != 1 || records != 0 {
						t.Fatal("out of order or repeated stop")
					}
					if name == "stop_error" {
						return fail
					}
					if name == "stop_cancel" {
						cancel()
					}
					return nil
				},
				after: func(context.Context) (stoppedGroupSample, error) {
					if stops != 1 {
						t.Fatal("sample before stop")
					}
					samples++
					o := after
					switch {
					case name == "after_error":
						return stoppedGroupSample{}, fail
					case name == "group_drift" && samples > 1, name == "record_drift" && records > 0, name == "late_drift" && recorded:
						o.groups[1]++
					case name == "unit_drift" && samples > 1:
						o.units.helperChanged++
					}
					return o, nil
				},
				record: func(step context.Context, stable func(context.Context) error) error {
					records++
					if records != 1 || stops != 1 || samples < 2 || clocks < 2 {
						t.Fatal("premature or repeated record")
					}
					if name == "record_error" {
						return fail
					}
					if name == "record_cancel" {
						cancel()
					}
					if err := stable(step); err != nil {
						return err
					}
					recorded = true
					if name == "late_cancel" {
						cancel()
					}
					return nil
				},
			}
			got, err := h.run(ctx, installed, original, boot)
			wantStops, wantRecords := 1, 0
			switch name {
			case "stable", "unmanaged":
				if err != nil || got != after || !recorded || samples < 4 {
					t.Fatal("missing stopped evidence", err, got, samples)
				}
				return
			case "boot", "original", "active_node", "before_error", "before_drift", "canceled", "authority", "clock_error", "clock_zero":
				wantStops = 0
			case "record_error", "record_cancel", "record_drift", "late_cancel", "late_drift":
				wantRecords = 1
			}
			if err != ErrRecoveryRequired || got != (stoppedGroupSample{}) || stops != wantStops || records != wantRecords {
				t.Fatal("unsafe stop or handoff", err, got, stops, records)
			}
		})
	}
}
