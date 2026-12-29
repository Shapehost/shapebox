package serviceinstall

import (
	"context"
	"errors"
	"testing"
)

func TestHelperDispatch(t *testing.T) {
	const boot = "01234567-89ab-cdef-0123-456789abcdef"
	const from uint64 = 10_000_000
	const deadline = from + 60_000_000
	for _, name := range []string{
		"stable", "unmanaged", "boot", "observe_error", "prepare_error", "late_observe",
		"node_drift", "helper_drift", "forwarding_drift", "control_drift",
		"missing_node", "missing_helper", "missing_forwarding", "extra_forwarding",
		"future_node", "future_helper", "future_forwarding", "clock_error", "clock_zero",
		"canceled", "prepare_cancel", "start_error", "start_cancel", "start_timeout",
		"start_backwards", "record_error", "record_timeout", "record_backwards", "late_cancel", "last_tick",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var installed Plan
			installed.Forwarding = &ForwardingPlan{}
			installed.Config.ManagedIPv4Forwarding = true
			first := rollbackUnits{
				bootID: boot, nodeControl: nodeMemoryCgroup,
				nodeChanged: from - 80, helperChanged: from - 40, forwardingChanged: from - 100,
			}
			now := from
			switch name {
			case "canceled":
				cancel()
			case "unmanaged", "extra_forwarding":
				installed.Forwarding = nil
				installed.Config.ManagedIPv4Forwarding = false
				if name == "unmanaged" {
					first.forwardingChanged = 0
				}
			case "boot":
				first.bootID = "01234567-89ab-cdef-0123-456789abcdee"
			case "missing_node":
				first.nodeChanged = 0
			case "missing_helper":
				first.helperChanged = 0
			case "missing_forwarding":
				first.forwardingChanged = 0
			case "future_node":
				first.nodeChanged = from + 1
			case "future_helper":
				first.helperChanged = from + 1
			case "future_forwarding":
				first.forwardingChanged = from + 1
			case "clock_zero":
				now = 0
			}

			failure := errors.New("injected dispatch failure")
			var observations, preparations, starts, records int
			d := helperDispatch{
				observe: func(_ context.Context, p Plan) (rollbackUnits, error) {
					observations++
					if p.Forwarding != installed.Forwarding || observations > 2 {
						t.Fatal("unexpected observation", observations)
					}
					if observations == 1 {
						if name == "observe_error" {
							return rollbackUnits{}, failure
						}
						return first, nil
					}
					if preparations != 1 {
						t.Fatal("second observation did not follow preparation")
					}
					last := first
					switch name {
					case "late_observe":
						return rollbackUnits{}, failure
					case "node_drift":
						last.nodeChanged++
					case "helper_drift":
						last.helperChanged++
					case "forwarding_drift":
						last.forwardingChanged++
					case "control_drift":
						last.nodeControl = ""
					}
					return last, nil
				},
				prepare: func(context.Context) error {
					preparations++
					if observations != 1 || preparations != 1 {
						t.Fatal("unexpected preparation")
					}
					switch name {
					case "prepare_error":
						return failure
					case "prepare_cancel":
						cancel()
					}
					return nil
				},
				clock: func() (uint64, error) {
					if name == "clock_error" {
						return 0, failure
					}
					return now, nil
				},
				start: func(step context.Context) error {
					starts++
					if _, ok := step.Deadline(); !ok || observations != 2 || starts != 1 || records != 0 {
						t.Fatal("unbounded, repeated or out-of-order start")
					}
					now += 100
					switch name {
					case "start_error":
						return failure
					case "start_cancel":
						cancel()
					case "start_timeout":
						now = deadline
					case "start_backwards":
						now = from - 1
					}
					return nil
				},
				record: func(step context.Context) error {
					records++
					if _, ok := step.Deadline(); !ok || starts != 1 || records != 1 {
						t.Fatal("unbounded, repeated or out-of-order record")
					}
					switch name {
					case "record_error":
						return failure
					case "record_timeout":
						now = deadline
					case "record_backwards":
						now--
					case "late_cancel":
						cancel()
					case "last_tick":
						now = deadline - 1
					}
					return nil
				},
			}
			got, dispatch, err := d.run(ctx, installed, boot)
			wantStarts, wantRecords := 0, 0
			switch name {
			case "stable", "unmanaged", "last_tick":
				if err != nil || got != first || dispatch != from || starts != 1 || records != 1 {
					t.Fatal("lost dispatch evidence", got, dispatch, err, starts, records)
				}
				return
			case "start_error", "start_cancel", "start_timeout", "start_backwards":
				wantStarts = 1
			case "record_error", "record_timeout", "record_backwards", "late_cancel":
				wantStarts, wantRecords = 1, 1
			}
			if err != ErrRecoveryRequired || got != (rollbackUnits{}) || dispatch != 0 || starts != wantStarts || records != wantRecords {
				t.Fatal("unsafe dispatch or handoff", got, dispatch, err, starts, records)
			}
		})
	}
}

func TestHelperDispatchPeers(t *testing.T) {
	before := rollbackUnits{
		bootID:      "01234567-89ab-cdef-0123-456789abcdef",
		nodeControl: nodeMemoryCgroup, forwardingControl: "/system.slice/" + networkUnitName,
		nodeChanged: 100, helperChanged: 110, forwardingChanged: 50,
	}
	for _, name := range []string{"stable", "boot", "node_transition", "node_control", "forwarding_transition", "forwarding_control"} {
		t.Run(name, func(t *testing.T) {
			after := stoppedUpgradeUnits{
				bootID:     before.bootID,
				node:       upgradeUnitObservation{changed: before.nodeChanged, control: before.nodeControl},
				helper:     upgradeUnitObservation{changed: before.helperChanged + 1, control: helperMemoryCgroup},
				forwarding: upgradeUnitObservation{changed: before.forwardingChanged, control: before.forwardingControl},
			}
			switch name {
			case "boot":
				after.bootID = "01234567-89ab-cdef-0123-456789abcdee"
			case "node_transition":
				after.node.changed++
			case "node_control":
				after.node.control = ""
			case "forwarding_transition":
				after.forwarding.changed++
			case "forwarding_control":
				after.forwarding.control = ""
			}
			if before.unchangedPeers(after) != (name == "stable") {
				t.Fatal("incorrect peer continuity result")
			}
		})
	}
}

func TestHelperDispatchBoundary(t *testing.T) {
	const lower, upper uint64 = 100, 140
	const deadline = lower + helperBudgetUsec
	for _, name := range []string{
		"stable", "lower", "upper", "zero", "replay", "future", "error", "cancel",
		"clock_error", "clock_backwards", "boundary_timeout", "start_backwards",
		"prepare_lost", "prepare_timeout", "prepare_cancel", "prepare_regression",
		"recheck_error", "recheck_drift", "recheck_timeout", "recheck_backwards", "recheck_cancel",
		"start_timeout", "record_backwards", "record_timeout", "last_tick",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			first := rollbackUnits{bootID: "boot", nodeChanged: 50, helperChanged: 80}
			now, sample := lower, lower+20
			var observations, preparations, clocks, calls, starts, records int
			var held context.Context
			d := helperDispatch{
				observe: func(step context.Context, _ Plan) (rollbackUnits, error) {
					observations++
					if observations == 3 {
						if step != held || clocks != 3 || starts != 0 || preparations != 2 {
							t.Fatal("unbound stopped recheck")
						}
						switch name {
						case "recheck_error":
							return first, ErrRecoveryRequired
						case "recheck_drift":
							changed := first
							changed.helperChanged++
							return changed, nil
						case "recheck_timeout":
							now = deadline
						case "recheck_backwards":
							now--
						case "recheck_cancel":
							cancel()
						}
					}
					return first, nil
				},
				prepare: func(step context.Context) error {
					preparations++
					if preparations == 1 {
						return nil
					}
					if preparations != 2 || step != held || clocks != 2 || starts != 0 || observations != 2 {
						t.Fatal("late checks outside the dispatch window")
					}
					switch name {
					case "prepare_lost":
						return ErrRecoveryRequired
					case "prepare_timeout":
						now = deadline
					case "prepare_cancel":
						cancel()
					case "prepare_regression":
						now--
					}
					return nil
				},
				clock: func() (uint64, error) {
					clocks++
					if name == "clock_error" && clocks == 2 {
						return 0, errors.New("lost clock")
					}
					return now, nil
				},
				boundary: func(step context.Context) (uint64, error) {
					calls++
					if _, ok := step.Deadline(); !ok || observations != 2 || clocks != 1 || calls != 1 || starts != 0 {
						t.Fatal("unbounded, repeated or out-of-order boundary")
					}
					held, now = step, upper
					switch name {
					case "lower":
						sample = lower
					case "upper":
						sample = upper
					case "zero":
						sample = 0
					case "replay":
						sample = lower - 1
					case "future":
						sample = upper + 1
					case "error":
						return sample, errors.New("lost observation")
					case "cancel":
						cancel()
					case "clock_backwards":
						now = lower - 1
					case "boundary_timeout":
						now, sample = deadline, deadline
					}
					return sample, nil
				},
				start: func(step context.Context) error {
					starts++
					if held != step || observations != 3 || clocks != 4 || starts != 1 {
						t.Fatal("lost dispatch window")
					}
					now++
					switch name {
					case "start_backwards":
						now = upper - 1
					case "start_timeout":
						now = deadline
					}
					return nil
				},
				record: func(step context.Context) error {
					records++
					if held != step || clocks != 5 || records != 1 {
						t.Fatal("lost record window")
					}
					switch name {
					case "record_backwards":
						now--
					case "record_timeout":
						now = deadline
					case "last_tick":
						now = deadline - 1
					}
					return nil
				},
			}
			got, from, err := d.run(ctx, Plan{}, first.bootID)
			if calls != 1 || held.Err() == nil {
				t.Fatal("missing boundary or leaked window")
			}
			wantStarts, wantRecords := 0, 0
			switch name {
			case "stable", "lower", "upper", "last_tick":
				if err != nil || got != first || from != sample || starts != 1 || records != 1 || clocks != 6 {
					t.Fatal("lost supervisor boundary", got, from, err, starts, records, clocks)
				}
				return
			case "start_backwards", "start_timeout":
				wantStarts = 1
			case "record_backwards", "record_timeout":
				wantStarts, wantRecords = 1, 1
			}
			if err != ErrRecoveryRequired || got != (rollbackUnits{}) || from != 0 || starts != wantStarts || records != wantRecords {
				t.Fatal("unsafe dispatch or handoff", got, from, err, starts, records)
			}
		})
	}
}
