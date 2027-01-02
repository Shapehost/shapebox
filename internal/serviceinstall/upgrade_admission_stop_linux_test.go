package serviceinstall

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAdmissionStop(t *testing.T) {
	const from uint64 = 10_000_000
	for _, name := range []string{
		"stable", "unmanaged", "at_dispatch", "at_sample", "boot", "original", "invocation", "cgroup", "before_error", "before_drift",
		"canceled", "authority", "clock_error", "clock_zero", "stop_error", "stop_cancel", "late_authority",
		"after_error", "after_boot", "helper_transition", "forwarding_transition", "node_early", "node_future",
		"clock_backwards", "stop_deadline", "helper_exec", "memory_drift", "unit_drift", "record_error",
		"record_cancel", "record_drift", "late_cancel", "late_drift", "properties", "removed", "reappeared",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if name == "canceled" {
				cancel()
			}
			f := newUpgradeFixture(t)
			proof := upgradeHistoricalProof{f.e, f.now}
			proof.Installed.Config.ManagedIPv4Forwarding = name != "unmanaged"
			proof.Installed.Forwarding = nil
			if proof.Installed.Config.ManagedIPv4Forwarding {
				proof.Installed.Forwarding = &ForwardingPlan{}
			}
			g := proof.Generation
			original := upgradeHelperProcess{pid: 41, start: 17, digest: proof.Installed.Agent.SHA256, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}}
			nodeProcess := original
			nodeProcess.pid, nodeProcess.start = 42, 18
			node, helper, forwarding := expectedStoppedUnits(proof.Installed)
			helper.MainPID = original.pid
			before := runningUpgradeUnits{
				node:    upgradeUnitObservation{ServiceState: node, changed: from - 80, started: from - 90, control: nodeMemoryCgroup, invocation: "0123456789abcdef0123456789abcdef"},
				helper:  upgradeUnitObservation{ServiceState: helper, changed: from - 100, control: helperMemoryCgroup},
				process: original, nodeProcess: nodeProcess, bootID: g.BootID,
				cgroupDevice: g.CgroupDevice, cgroupInode: g.CgroupInode,
			}
			before.node.ActiveState, before.node.SubState, before.node.MainPID = "active", "running", nodeProcess.pid
			if proof.Installed.Forwarding != nil {
				before.forwarding = upgradeUnitObservation{ServiceState: forwarding, changed: from - 200}
			}
			after := stoppedUpgradeUnits{
				node:   upgradeUnitObservation{ServiceState: node, changed: from + 10},
				helper: before.helper, forwarding: before.forwarding, process: original, bootID: g.BootID,
				meminfo: "MemTotal: 8388608 kB\n", nodeMemory: "MainPID=0\nControlGroup=\nMemoryMax=268435456\nMemorySwapMax=0\n",
			}
			switch name {
			case "removed":
				after.node.control = nodeMemoryCgroup
			case "at_dispatch":
				after.node.changed = from
			case "at_sample":
				after.node.changed = from + 20
			case "boot":
				before.bootID = ""
			case "original":
				before.process.executable.Ino++
			case "invocation":
				before.node.invocation = ""
			case "cgroup":
				before.cgroupInode++
			case "after_boot":
				after.bootID = ""
			case "helper_exec":
				after.process.executable.Ino++
			case "helper_transition":
				after.helper.changed++
			case "forwarding_transition":
				after.forwarding.changed++
			case "node_early":
				after.node.changed = from - 1
			case "node_future":
				after.node.changed = from + 21
			}
			fail := errors.New("injected admission stop failure")
			var reads, clocks, stops, samples, records int
			var recorded bool
			h := admissionStop{
				before: func(context.Context) (runningUpgradeUnits, error) {
					reads++
					if stops != 0 || reads > 2 {
						t.Fatal("unexpected running observation")
					}
					if name == "before_error" {
						return runningUpgradeUnits{}, fail
					}
					o := before
					if reads == 2 && name == "before_drift" {
						o.nodeProcess.start++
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
					if reads != 2 || clocks == 1 && stops != 0 || clocks == 2 && samples != 1 {
						t.Fatal("clock outside dispatch or first stopped observation")
					}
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
						return from + 30_000_000, nil
					}
					return from + 20, nil
				},
				stop: func(step context.Context) error {
					if deadline, ok := step.Deadline(); !ok || time.Until(deadline) > 30*time.Second {
						t.Fatal("unbounded admission stop")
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
				after: func(context.Context) (stoppedUpgradeUnits, error) {
					if stops != 1 {
						t.Fatal("sample before stop")
					}
					samples++
					o := after
					switch {
					case name == "after_error":
						return stoppedUpgradeUnits{}, fail
					case name == "memory_drift" && samples > 1, name == "record_drift" && records > 0, name == "late_drift" && recorded:
						o.meminfo = "MemTotal: 8388607 kB\n"
					case name == "unit_drift" && samples > 1:
						o.node.changed++
					case name == "properties" && samples > 1:
						o.nodeMemory = "MainPID=0\nControlGroup=" + nodeMemoryCgroup + "\nMemoryMax=268435456\nMemorySwapMax=0\n"
					case name == "removed" && samples > 1:
						o.node.control = ""
					case name == "reappeared" && samples > 1:
						o.node.control = nodeMemoryCgroup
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
			trace := new(admissionTrace)
			got, err := h.run(context.WithValue(ctx, admissionTraceKey{}, trace), proof, original)
			want := map[string]string{
				"stop_error": "job", "stop_cancel": "canceled", "late_authority": "authority",
				"after_error": "first", "helper_transition": "helper", "node_early": "early",
				"node_future": "clock", "memory_drift": "memory", "unit_drift": "transition",
				"record_error": "record", "record_cancel": "canceled", "record_drift": "memory",
				"late_cancel": "canceled", "late_drift": "memory", "properties": "properties",
				"removed": "cgroup", "reappeared": "cgroup",
			}[name]
			if first := trace.first.Load(); want != "" && (first == nil || *first != "child-stop-"+want) || err == nil && first != nil {
				t.Fatalf("incorrect admission diagnostic, want %q", want)
			}
			wantStops, wantRecords := 1, 0
			switch name {
			case "stable", "unmanaged", "at_dispatch", "at_sample":
				if err != nil || got != after || !recorded || samples < 4 {
					t.Fatal("missing stopped evidence", err, got, samples)
				}
				return
			case "boot", "original", "invocation", "cgroup", "before_error", "before_drift", "canceled", "authority", "clock_error", "clock_zero":
				wantStops = 0
			case "record_error", "record_cancel", "record_drift", "late_cancel", "late_drift":
				wantRecords = 1
			}
			if err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) || stops != wantStops || records != wantRecords {
				t.Fatal("unsafe stop or handoff", err, got, stops, records)
			}
		})
	}
}

func TestAdmissionTimeout(t *testing.T) {
	trace := new(admissionTrace)
	ctx := context.WithValue(t.Context(), admissionTraceKey{}, trace)
	expired, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	if refuseAdmission(expired, "child-stop-first") != ErrRecoveryRequired || refuseAdmission(ctx, "child-stop-record") != ErrRecoveryRequired {
		t.Fatal("diagnostics changed refusal")
	}
	if first := trace.first.Load(); first == nil || *first != "child-stop-timeout" {
		t.Fatal("lost the original deadline")
	}
}
