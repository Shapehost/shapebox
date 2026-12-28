package serviceinstall

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestUpgradeHelperHealth(t *testing.T) {
	testHelperHealth(t, false)
}

func TestRestoredHelperHealth(t *testing.T) {
	testHelperHealth(t, true)
}

func testHelperHealth(t *testing.T, restored bool) {
	t.Helper()
	cases := []string{
		"stack_ok", "stack_wrong", "stack_missing", "stack_before", "stack_after", "stack_final", "stack_restart", "stack_inode", "stack_timeout", "stable", "envelope", "grant", "original", "helper_early", "helper_future", "restart",
		"executable", "boot", "active_node", "late_node", "late_forwarding", "forwarding", "observation_error", "process_drift", "memory_drift",
		"generation_error", "generation_digest", "preflight", "stack", "cgroup", "cgroup_drift",
		"clock_error", "clock_backwards", "deadline", "probe_timeout", "authority", "late_authority",
		"canceled",
	}
	if restored {
		cases = append(cases, "reused_cgroup", "changed_device", "target_digest", "target_generation")
	} else {
		cases = append(cases, "record_error", "record_timeout", "stack_limits_missing", "stack_limits_different", "stack_limits_error", "stack_limits_timeout", "stack_limits_cancel", "stack_limits_drift", "stack_limits_restart", "stack_limits_authority")
	}
	for _, name := range cases {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			withStack := strings.HasPrefix(name, "stack_")
			if name != "envelope" && !withStack {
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
			var g hostruntime.HostGeneration
			if !canonicalUpgradeRecord(string(upgradeJSON(t, proof.Generation)), &g) {
				t.Fatal("invalid fixture generation")
			}
			g.CgroupInode++
			if !restored {
				g.HelperSHA256 = f.a.Artifacts.Helper
				*g.Artifacts = f.a.Artifacts
				if g.ResourceEnvelope != nil {
					g.ResourceEnvelope.NodeExecutableSHA256 = g.HelperSHA256
				}
			}

			const from uint64 = 10_000_000
			const end = from + 60_000_000
			now := from + 200
			target := upgradeJournalStamp{Dev: 1, Ino: 3, Size: f.b.TargetAgentSize}
			original := upgradeHelperProcess{pid: 41, start: 8, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}, digest: proof.Generation.HelperSHA256}
			proc := upgradeHelperProcess{pid: 42, start: 9, executable: target, digest: g.HelperSHA256}
			if restored {
				proc.executable = original.executable
			}
			node, helper, forwarding := expectedStoppedUnits(proof.Installed)
			helper.MainPID = proc.pid
			sample := stoppedUpgradeUnits{
				node:    upgradeUnitObservation{ServiceState: node, changed: from - 100},
				helper:  upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, changed: from + 100, started: from + 10, invocation: "0123456789abcdef0123456789abcdef"},
				process: proc, bootID: g.BootID,
				meminfo: fmt.Sprintf("MemTotal: %d kB\n", proof.Host.MemoryTotalBytes/1024),
			}
			if proof.Installed.Forwarding != nil {
				sample.forwarding = upgradeUnitObservation{ServiceState: forwarding, changed: from - 200}
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "grant":
				plan.Authorization.Signature = ""
			case "original":
				original.digest = f.a.Artifacts.Helper
			case "reused_cgroup":
				g.CgroupInode = proof.Generation.CgroupInode
			case "changed_device":
				g.CgroupDevice++
			case "target_digest":
				sample.process.digest = f.a.Artifacts.Helper
			case "target_generation":
				g.HelperSHA256 = f.a.Artifacts.Helper
				*g.Artifacts = f.a.Artifacts
			case "helper_early":
				sample.helper.changed = from - 1
			case "helper_future":
				sample.helper.changed = now + 1
			case "restart":
				sample.process.start = original.start
			case "executable":
				sample.process.executable.Ino++
			case "boot":
				sample.bootID = ""
			case "late_node":
				sample.node.changed = from + 1
			case "late_forwarding":
				sample.forwarding.changed = from + 1
			case "active_node":
				sample.node.ActiveState = "active"
			case "forwarding":
				sample.forwarding.ActiveState = "failed"
			case "preflight":
				g.PreflightPolicySHA256 = hash([]byte("other policy"))
			case "stack":
				g.Artifacts.Firecracker = hash([]byte("other stack"))
			case "deadline":
				now = end
			case "canceled":
				cancel()
			}
			observations, groups, probes, writes := 0, 0, 0, 0
			captured := false
			limits := 0
			h := helperHealthReview{
				failedProbe: func(current stoppedUpgradeUnits, inode uint64) {
					if captured || current != sample || inode != g.CgroupInode || writes != 0 || observations < 2 || groups < 2 {
						t.Fatal("unconfirmed candidate")
					}
					captured = true
				},
				clock: func() (uint64, error) {
					if name == "clock_error" {
						return 0, ErrRecoveryRequired
					}
					return now, nil
				},
				observe: func(_ context.Context, digest string, installed Plan) (stoppedUpgradeUnits, error) {
					if digest != proc.digest || restored && installed.Digest != proof.Installed.Digest {
						t.Fatal("observing wrong helper")
					}
					observations++
					if name == "observation_error" {
						return stoppedUpgradeUnits{}, ErrRecoveryRequired
					}
					got := sample
					if name == "stack_limits_restart" && limits > 0 {
						got.process.start++
					}
					if probes > 0 {
						switch name {
						case "process_drift", "stack_restart":
							got.process.start++
						case "memory_drift":
							got.meminfo = "MemTotal: 1 kB\n"
						}
					}
					return got, nil
				},
				cgroup: func() (uint64, uint64, error) {
					groups++
					inode := g.CgroupInode
					if name == "cgroup" || (name == "cgroup_drift" || name == "stack_inode") && probes > 0 {
						inode++
					}
					return g.CgroupDevice, inode, nil
				},
				generation: func(step context.Context, pid int) (hostruntime.GenerationObservation, error) {
					probes++
					if _, ok := step.Deadline(); !ok || pid != proc.pid || observations == 0 || groups == 0 {
						t.Fatal("probe without bounded process and cgroup observations")
					}
					reply := hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}
					switch name {
					case "generation_error":
						return hostruntime.GenerationObservation{}, ErrRecoveryRequired
					case "generation_digest":
						reply.SHA256 = hash(nil)
					case "clock_backwards":
						now--
					case "probe_timeout":
						now = end
					}
					return reply, nil
				},
			}
			continuity := 0
			if withStack {
				h.generation = nil
				h.stack.probe = func(step context.Context, pid int) (hostruntime.StoppedStackObservation, error) {
					probes++
					if _, ok := step.Deadline(); !ok || pid != proc.pid || continuity != 1 {
						t.Fatal("unbound stopped stack probe")
					}
					stack := hostruntime.StoppedStackObservation{Version: 1, Scope: "stopped_stack_observation", SHA256: g.StoppedStackSHA256()}
					if name == "stack_wrong" {
						stack.SHA256 = hash(nil)
					}
					if name == "stack_timeout" {
						now = end
					}
					return stack, nil
				}
				if name != "stack_limits_missing" {
					h.stack.incompatibleLimits = func(step context.Context, pid int, p upgradeJournalPlan, b upgradeHistoricalProof, d, i uint64) (bool, error) {
						limits++
						if _, ok := step.Deadline(); !ok || restored || limits != 1 || continuity != 1 || probes != 1 || writes != 0 || pid != proc.pid || d != g.CgroupDevice || i != g.CgroupInode || p.Binding.TargetAgentSHA256 != g.HelperSHA256 || b.Generation.SHA256() != proof.Generation.SHA256() {
							t.Fatal("unbound limits comparison")
						}
						switch name {
						case "stack_limits_error":
							return true, ErrRecoveryRequired
						case "stack_limits_cancel":
							cancel()
						case "stack_limits_timeout":
							now = end
						}
						return strings.HasPrefix(name, "stack_limits_"), nil
					}
				}
				if name != "stack_missing" {
					h.stack.continuity = func(step context.Context, u stoppedUpgradeUnits, d, i uint64) error {
						continuity++
						if step.Err() != nil || u != sample || d != g.CgroupDevice || i != g.CgroupInode {
							t.Fatal("wrong continuity pins")
						}
						if name == "stack_limits_drift" && limits > 0 || name == "stack_before" || name == "stack_after" && probes > 0 || name == "stack_final" && (restored && continuity == 3 || !restored && continuity == 4) {
							return ErrRecoveryRequired
						}
						return nil
					}
				}
			}
			check := func(step context.Context) error {
				if name == "stack_limits_authority" && limits > 0 || step.Err() != nil || name == "authority" || name == "late_authority" && probes > 0 {
					return ErrRecoveryRequired
				}
				return nil
			}
			record := func(step context.Context, verify func(context.Context) error) error {
				writes++
				if writes != 1 || probes == 0 || observations < 2 || groups < 2 || verify == nil {
					t.Fatal("premature or repeated verification write")
				}
				if err := verify(step); err != nil {
					return err
				}
				switch name {
				case "record_error":
					return ErrRecoveryRequired
				case "record_timeout":
					now = end
				}
				return nil
			}
			var got stoppedUpgradeUnits
			var digest string
			var err error
			wantWrites := 1
			if restored {
				got, digest, err = h.verifyRestored(ctx, proof, plan, original, from, check)
				wantWrites = 0
			} else {
				got, digest, err = h.verify(ctx, proof, plan, target, original, from, check, record)
			}
			if !restored && (name == "stack_ok" || strings.HasPrefix(name, "stack_limits_") && name != "stack_limits_missing") && limits != 1 {
				t.Fatal("did not compare candidate limits")
			}
			if name == "stack_limits_different" && continuity != 2 {
				t.Fatal("missing second resource sample")
			}
			wantCapture := !restored && (name == "stack_limits_different" || name == "generation_error" || name == "generation_digest" || name == "preflight" || name == "stack")
			if captured != wantCapture {
				t.Fatal("unexpected candidate capture", captured)
			}
			if name == "stack_ok" && continuity != 3+wantWrites {
				t.Fatal("missing continuity check", continuity)
			}
			if name == "stable" || name == "stack_ok" {
				if err != nil || got != sample || digest != g.SHA256() || writes != wantWrites || probes != 1 || observations < 2 || groups < 2 {
					t.Fatal("lost verified helper observation", err, writes)
				}
				return
			}
			if err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) || digest != "" {
				t.Fatal("returned uncertain helper evidence", err)
			}
			want := 0
			if name == "record_error" || name == "record_timeout" || name == "stack_final" && !restored {
				want = 1
			}
			if writes != want {
				t.Fatal("unexpected verification write count", writes)
			}
		})
	}
}
