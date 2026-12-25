package serviceinstall

import (
	"context"
	"fmt"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestUpgradeHelperHealth(t *testing.T) {
	for _, name := range []string{
		"stable", "envelope", "grant", "original", "helper_early", "helper_future", "restart",
		"executable", "boot", "active_node", "late_node", "late_forwarding", "forwarding", "observation_error", "process_drift", "memory_drift",
		"generation_error", "generation_digest", "preflight", "stack", "cgroup", "cgroup_drift",
		"clock_error", "clock_backwards", "deadline", "probe_timeout", "authority", "late_authority",
		"record_error", "record_timeout", "canceled",
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			if name != "envelope" {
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
			g.HelperSHA256 = f.a.Artifacts.Helper
			*g.Artifacts = f.a.Artifacts
			if g.ResourceEnvelope != nil {
				g.ResourceEnvelope.NodeExecutableSHA256 = g.HelperSHA256
			}

			const from uint64 = 10_000_000
			const end = from + 60_000_000
			now := from + 200
			target := upgradeJournalStamp{Dev: 1, Ino: 3, Size: f.b.TargetAgentSize}
			original := upgradeHelperProcess{pid: 41, start: 8, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}, digest: proof.Generation.HelperSHA256}
			proc := upgradeHelperProcess{pid: 42, start: 9, executable: target, digest: g.HelperSHA256}
			node, helper, forwarding := expectedStoppedUnits(proof.Installed)
			helper.MainPID = proc.pid
			sample := stoppedUpgradeUnits{
				node:    upgradeUnitObservation{ServiceState: node, changed: from - 100},
				helper:  upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, changed: from + 100},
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
				original.digest = g.HelperSHA256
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
			h := helperHealthReview{
				clock: func() (uint64, error) {
					if name == "clock_error" {
						return 0, ErrRecoveryRequired
					}
					return now, nil
				},
				observe: func(_ context.Context, digest string, _ Plan) (stoppedUpgradeUnits, error) {
					if digest != proc.digest {
						t.Fatal("observing wrong helper")
					}
					observations++
					if name == "observation_error" {
						return stoppedUpgradeUnits{}, ErrRecoveryRequired
					}
					got := sample
					if probes > 0 {
						switch name {
						case "process_drift":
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
					if name == "cgroup" || name == "cgroup_drift" && probes > 0 {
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
			check := func(step context.Context) error {
				if step.Err() != nil || name == "authority" || name == "late_authority" && probes > 0 {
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
			got, digest, err := h.verify(ctx, proof, plan, target, original, from, check, record)
			if name == "stable" {
				if err != nil || got != sample || digest != g.SHA256() || writes != 1 {
					t.Fatal("lost verified helper observation", err, writes)
				}
				return
			}
			if err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) || digest != "" {
				t.Fatal("returned uncertain helper evidence", err)
			}
			want := 0
			if name == "record_error" || name == "record_timeout" {
				want = 1
			}
			if writes != want {
				t.Fatal("unexpected verification write count", writes)
			}
		})
	}
}
