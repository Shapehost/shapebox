package serviceinstall

import (
	"context"
	"fmt"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestStartRestoredHelper(t *testing.T) {
	for _, name := range []string{
		"envelope", "missing_continuity", "stable", "wrong_stop", "changed_stop", "prepare", "lost_reply", "dispatch_timeout",
		"node_transition", "node_control", "forwarding_control", "late_authority", "probe_timeout", "canceled",
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			envelope := name == "envelope" || name == "missing_continuity"
			if !envelope {
				f.e.Installed.Config.ResourceEnvelope = false
				f.e.Installed = sealFixture(f.e.Installed)
				f.b.FromPlanSHA256 = f.e.Installed.Digest
				f.e.Generation.ResourceEnvelope = nil
				f.b.GenerationSHA256 = f.e.Generation.SHA256()
				f.a.GenerationSHA256 = f.b.GenerationSHA256
			}
			var auth upgradeAuthorization
			if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
				t.Fatal("invalid fixture authorization")
			}
			plan := upgradeJournalPlan{1, f.b, auth}
			proof := upgradeHistoricalProof{f.e, f.now}
			g := proof.Generation
			g.CgroupInode++
			original := upgradeHelperProcess{pid: 41, start: 8, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}, digest: g.HelperSHA256}
			proc := original
			proc.pid++
			proc.start++
			const from uint64 = 10_000_000
			now := from
			clock := func() (uint64, error) { return now, nil }
			node, helper, forwarding := expectedStoppedUnits(proof.Installed)
			helper.MainPID = proc.pid
			stopped := rollbackUnits{bootID: g.BootID, nodeChanged: from - 300, helperChanged: from - 100}
			sample := stoppedUpgradeUnits{
				node:    upgradeUnitObservation{ServiceState: node, changed: stopped.nodeChanged},
				helper:  upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, changed: from + 100},
				process: proc, bootID: g.BootID,
				meminfo: fmt.Sprintf("MemTotal: %d kB\n", proof.Host.MemoryTotalBytes/1024),
			}
			if proof.Installed.Forwarding != nil {
				stopped.forwardingChanged = from - 400
				sample.forwarding = upgradeUnitObservation{ServiceState: forwarding, changed: stopped.forwardingChanged}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if name == "canceled" {
				cancel()
			}
			reads, prepares, starts, probes := 0, 0, 0, 0
			dispatch := helperDispatch{
				clock: clock,
				observe: func(_ context.Context, p Plan) (rollbackUnits, error) {
					if p.Digest != proof.Installed.Digest || starts != 0 {
						t.Fatal("unexpected stopped observation")
					}
					reads++
					current := stopped
					if name == "wrong_stop" || name == "changed_stop" && reads == 2 {
						current.helperChanged++
					}
					return current, nil
				},
				prepare: func(context.Context) error {
					prepares++
					if name == "prepare" {
						return ErrRecoveryRequired
					}
					return nil
				},
				start: func(step context.Context) error {
					starts++
					if _, ok := step.Deadline(); !ok || prepares != 1 || reads < 2 || starts != 1 {
						t.Fatal("invalid helper start", prepares, reads, starts)
					}
					now += 200
					switch name {
					case "lost_reply":
						return ErrRecoveryRequired
					case "dispatch_timeout":
						now = from + helperBudgetUsec
					}
					return nil
				},
				record: func(context.Context) error {
					t.Fatal("rollback attempted a forward journal write")
					return ErrRecoveryRequired
				},
			}
			health := helperHealthReview{
				clock: clock,
				observe: func(_ context.Context, digest string, p Plan) (stoppedUpgradeUnits, error) {
					if starts != 1 || digest != original.digest || p.Digest != proof.Installed.Digest {
						t.Fatal("unexpected helper observation")
					}
					current := sample
					switch name {
					case "node_transition":
						current.node.changed++
					case "node_control":
						current.node.control = "/different"
					case "forwarding_control":
						current.forwarding.control = "/different"
					}
					return current, nil
				},
				cgroup: func() (uint64, uint64, error) { return g.CgroupDevice, g.CgroupInode, nil },
				generation: func(step context.Context, pid int) (hostruntime.GenerationObservation, error) {
					probes++
					if _, ok := step.Deadline(); !ok || pid != proc.pid {
						t.Fatal("unexpected probe")
					}
					if name == "probe_timeout" {
						now = from + helperBudgetUsec
					}
					return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}, nil
				},
			}
			continuity := 0
			if envelope {
				sample.helper.started = from + 50
				sample.helper.invocation = "0123456789abcdef0123456789abcdef"
				health.generation = nil
				health.stack.probe = func(_ context.Context, pid int) (hostruntime.StoppedStackObservation, error) {
					probes++
					if pid != proc.pid || continuity != 1 {
						t.Fatal("unbound stack")
					}
					return hostruntime.StoppedStackObservation{Version: 1, Scope: "stopped_stack_observation", SHA256: g.StoppedStackSHA256()}, nil
				}
				if name == "envelope" {
					health.stack.continuity = func(_ context.Context, first stoppedUpgradeUnits, d, i uint64) error {
						continuity++
						if first != sample || d != g.CgroupDevice || i != g.CgroupInode {
							t.Fatal("unbound continuity")
						}
						return nil
					}
				}
			}
			check := func(context.Context) error {
				if name == "late_authority" && starts != 0 {
					return ErrRecoveryRequired
				}
				return nil
			}
			got, digest, err := startRestoredHelper(ctx, proof, plan, original, stopped, dispatch, health, check)
			wantStarts, wantProbes := 1, 0
			switch name {
			case "missing_continuity", "wrong_stop", "changed_stop", "prepare", "canceled":
				wantStarts = 0
			case "envelope", "stable", "probe_timeout":
				wantProbes = 1
			}
			if starts != wantStarts || probes != wantProbes {
				t.Fatal("unexpected start or probe count", starts, probes)
			}
			if name == "envelope" && continuity != 3 {
				t.Fatal("continuity checks", continuity)
			}
			if name == "stable" || name == "envelope" {
				if err != nil || got != sample || digest != g.SHA256() {
					t.Fatal("missing source health", err)
				}
			} else if err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) || digest != "" {
				t.Fatal("returned uncertain helper evidence", err)
			}
		})
	}
}
