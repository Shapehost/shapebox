package serviceinstall

import (
	"context"
	"fmt"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// The stopped-stack protocol has no authenticated negative response. Even
// with an unchanged helper and valid continuity, a missing or mismatched
// observation cannot authorize a candidate stop or a verified append.
func TestStoppedStackUncertainty(t *testing.T) {
	for _, direction := range []string{"target", "restored"} {
		for _, fault := range []string{"unavailable", "empty", "wrong_scope", "wrong_digest", "digest_with_error", "canceled"} {
			t.Run(direction+"/"+fault, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				f := newUpgradeFixture(t)
				var auth upgradeAuthorization
				if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
					t.Fatal("invalid fixture authorization")
				}
				plan := upgradeJournalPlan{1, f.b, auth}
				proof := upgradeHistoricalProof{f.e, f.now}
				restored := direction == "restored"
				g, err := expectedUpgradeGeneration(plan, proof, restored, proof.Generation.CgroupInode+1)
				if err != nil {
					t.Fatal(err)
				}
				original := upgradeHelperProcess{pid: 41, start: 8, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}, digest: proof.Generation.HelperSHA256}
				target := upgradeJournalStamp{Dev: 1, Ino: 3, Size: f.b.TargetAgentSize}
				if restored {
					target = original.executable
				}
				const from uint64 = 10_000_000
				node, helper, forwarding := expectedStoppedUnits(proof.Installed)
				helper.MainPID = 42
				sample := stoppedUpgradeUnits{
					node:    upgradeUnitObservation{ServiceState: node, changed: from - 100},
					helper:  upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, changed: from + 100, started: from + 10, invocation: "0123456789abcdef0123456789abcdef"},
					process: upgradeHelperProcess{pid: helper.MainPID, start: 9, executable: target, digest: g.HelperSHA256},
					bootID:  g.BootID, meminfo: fmt.Sprintf("MemTotal: %d kB\n", proof.Host.MemoryTotalBytes/1024),
				}
				if proof.Installed.Forwarding != nil {
					sample.forwarding = upgradeUnitObservation{ServiceState: forwarding, changed: from - 200}
				}
				probes, checks := 0, 0
				h := helperHealthReview{
					clock:       func() (uint64, error) { return from + 200, nil },
					observe:     func(context.Context, string, Plan) (stoppedUpgradeUnits, error) { return sample, nil },
					cgroup:      func() (uint64, uint64, error) { return g.CgroupDevice, g.CgroupInode, nil },
					failedProbe: func(stoppedUpgradeUnits, uint64) { t.Fatal("captured uncertain candidate") },
				}
				h.stack.continuity = func(context.Context, stoppedUpgradeUnits, uint64, uint64) error {
					checks++
					return nil
				}
				h.stack.probe = func(_ context.Context, pid int) (hostruntime.StoppedStackObservation, error) {
					probes++
					if pid != helper.MainPID || checks != 1 {
						t.Fatal("missing initial continuity")
					}
					stack := hostruntime.StoppedStackObservation{Version: 1, Scope: "stopped_stack_observation", SHA256: g.StoppedStackSHA256()}
					switch fault {
					case "unavailable":
						return hostruntime.StoppedStackObservation{}, ErrRecoveryRequired
					case "empty":
						return hostruntime.StoppedStackObservation{}, nil
					case "wrong_scope":
						stack.Scope = "generation_observation"
					case "wrong_digest":
						stack.SHA256 = proof.Generation.StoppedStackSHA256()
						if !stack.Valid() || stack.SHA256 == g.StoppedStackSHA256() {
							t.Fatal("expected a valid digest for the original stack")
						}
					case "digest_with_error":
						return stack, ErrRecoveryRequired
					case "canceled":
						cancel()
					}
					return stack, nil
				}
				record := func(context.Context, func(context.Context) error) error {
					t.Fatal("recorded uncertain candidate")
					return nil
				}
				if restored {
					record = nil
				}
				got, digest, err := h.verifyStart(ctx, proof, plan, target, restored, original, from, func(context.Context) error { return nil }, record)
				if probes != 1 || err != ErrRecoveryRequired || got != (stoppedUpgradeUnits{}) || digest != "" {
					t.Fatal("unexpected stopped-stack outcome", probes, err)
				}
			})
		}
	}
}
