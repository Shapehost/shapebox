package serviceinstall

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestStopUpgradeCandidate(t *testing.T) {
	const boot = "01234567-89ab-cdef-0123-456789abcdef"
	const from uint64 = 10_000_000
	for _, name := range []string{
		"stable", "retained", "unmanaged", "missing_root", "missing_slice", "missing_transition",
		"late_transition", "reused_inode", "missing_inode", "active_node", "node_transition",
		"forwarding_transition", "bad_invocation", "canceled", "authority", "process_drift",
		"memory_drift", "invocation_drift", "intent_error", "nil_journal", "journal_error",
		"late_journal", "lost_reply", "root_changed", "slice_changed", "node_changed",
		"helper_changed", "forwarding_changed", "late_drift",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var installed Plan
			installed.Agent.SHA256 = hash([]byte("candidate"))
			if name != "unmanaged" {
				installed.Config.ManagedIPv4Forwarding = true
				installed.Forwarding = &ForwardingPlan{}
			}
			process := upgradeHelperProcess{pid: 41, start: 17, digest: installed.Agent.SHA256, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}}
			node, helper, forwarding := expectedStoppedUnits(installed)
			helper.MainPID = process.pid
			candidate := stoppedUpgradeUnits{
				bootID: boot, process: process, meminfo: "MemTotal: 1024 kB\n",
				node: upgradeUnitObservation{ServiceState: node, changed: from - 400},
				helper: upgradeUnitObservation{
					ServiceState: helper, changed: from - 100, started: from - 105,
					invocation: "0123456789abcdef0123456789abcdef", control: helperMemoryCgroup,
				},
			}
			if installed.Forwarding != nil {
				candidate.forwarding = upgradeUnitObservation{ServiceState: forwarding, changed: from - 500}
			}
			previous := stoppedGroupSample{
				units:  rollbackUnits{bootID: boot, nodeChanged: candidate.node.changed, helperChanged: from - 200, forwardingChanged: candidate.forwarding.changed},
				groups: [5]uint64{1, 2, 3, 4, 5},
			}
			if installed.Forwarding == nil {
				previous.groups[4] = 0
			}
			inode := uint64(6)
			after := previous
			after.units.helperChanged = from + 10
			after.groups[3] = 0
			switch name {
			case "retained":
				after.groups[3] = inode
			case "missing_root":
				previous.groups[0] = 0
			case "missing_slice":
				previous.groups[1] = 0
			case "missing_transition":
				previous.units.helperChanged = 0
			case "late_transition":
				previous.units.helperChanged = candidate.helper.started + 1
			case "reused_inode":
				inode = previous.groups[3]
			case "missing_inode":
				inode = 0
			case "active_node":
				candidate.node.ActiveState = "active"
			case "node_transition":
				previous.units.nodeChanged++
			case "forwarding_transition":
				previous.units.forwardingChanged++
			case "bad_invocation":
				candidate.helper.invocation = ""
			case "canceled":
				cancel()
			case "root_changed":
				after.groups[0] = 7
			case "slice_changed":
				after.groups[1] = 7
			case "node_changed":
				after.groups[2] = 7
			case "helper_changed":
				after.groups[3] = previous.groups[3]
			case "forwarding_changed":
				after.groups[4] = 7
			}
			fail := errors.New("injected candidate stop failure")
			var intents, clocks, stops, samples int
			var written, checked bool
			h := helperStop{
				before: func(context.Context) (stoppedUpgradeUnits, error) {
					if stops != 0 {
						t.Fatal("running observation after stop")
					}
					o := candidate
					switch {
					case name == "process_drift":
						o.process.executable.Ino++
					case name == "memory_drift" && written:
						o.meminfo = "MemTotal: 2048 kB\n"
					case name == "invocation_drift" && checked:
						o.helper.invocation = "1123456789abcdef0123456789abcdef"
					}
					return o, nil
				},
				check: func(context.Context) error {
					if name == "authority" {
						return fail
					}
					return nil
				},
				clock: func() (uint64, error) {
					clocks++
					if clocks == 1 {
						return from, nil
					}
					return from + 20, nil
				},
				stop: func(step context.Context) error {
					stops++
					if !written || !checked || stops != 1 || clocks != 1 {
						t.Fatal("premature or repeated candidate stop")
					}
					if deadline, ok := step.Deadline(); !ok || time.Until(deadline) > 40*time.Second {
						t.Fatal("unbounded candidate stop")
					}
					if name == "lost_reply" {
						return fail
					}
					return nil
				},
				after: func(context.Context) (stoppedGroupSample, error) {
					if stops != 1 || name == "lost_reply" {
						t.Fatal("stopped observation without confirmed stop")
					}
					samples++
					o := after
					if name == "late_drift" && samples > 1 {
						o.groups[3] = inode
					}
					return o, nil
				},
				record: func(context.Context, func(context.Context) error) error {
					t.Fatal("unexpected forward record")
					return fail
				},
			}
			intent := func(step context.Context, stable func(context.Context) error) (func(context.Context) error, error) {
				intents++
				if intents != 1 || stops != 0 {
					t.Fatal("repeated or late intent")
				}
				if err := stable(step); err != nil {
					return nil, err
				}
				if name == "intent_error" {
					return nil, fail
				}
				written = true
				if err := stable(step); err != nil {
					return nil, err
				}
				if name == "nil_journal" {
					return nil, nil
				}
				return func(context.Context) error {
					if name == "journal_error" || name == "late_journal" && stops != 0 {
						return fail
					}
					checked = true
					return nil
				}, nil
			}
			got, err := stopUpgradeCandidate(ctx, installed, candidate, previous, 1024*1024, inode, h, intent)
			wantStops := 0
			switch name {
			case "stable", "retained", "unmanaged":
				if err != nil || got != after || stops != 1 || samples < 2 {
					t.Fatal("missing stopped evidence", err, got, stops, samples)
				}
				return
			case "late_journal", "lost_reply", "root_changed", "slice_changed", "node_changed", "helper_changed", "forwarding_changed", "late_drift":
				wantStops = 1
			case "memory_drift", "invocation_drift", "intent_error", "nil_journal", "journal_error":
				if intents != 1 {
					t.Fatal("intent path was not exercised")
				}
			default:
				if intents != 0 {
					t.Fatal("intent attempted without valid candidate")
				}
			}
			if err != ErrRecoveryRequired || got != (stoppedGroupSample{}) || stops != wantStops {
				t.Fatal("unsafe candidate stop or handoff", err, got, stops)
			}
		})
	}
}
