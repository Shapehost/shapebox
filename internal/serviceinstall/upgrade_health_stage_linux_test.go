package serviceinstall

import (
	"context"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

func TestUpgradeHealthStage(t *testing.T) {
	for _, name := range []string{"stable", "plan", "previous_start", "different_invocation", "exit", "expired", "late", "process_drift", "canceled"} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			var auth upgradeAuthorization
			if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
				t.Fatal("authorization")
			}
			plan := upgradeJournalPlan{1, f.b, auth}
			proof := upgradeHistoricalProof{f.e, f.now}
			var g hostruntime.HostGeneration
			if !canonicalUpgradeRecord(string(upgradeJSON(t, proof.Generation)), &g) {
				t.Fatal("generation")
			}
			g.CgroupInode++
			g.HelperSHA256 = f.a.Artifacts.Helper
			*g.Artifacts = f.a.Artifacts
			g.ResourceEnvelope.NodeExecutableSHA256 = g.HelperSHA256
			w, rows := healthJournalFixture()
			for _, row := range rows {
				row["_BOOT_ID"] = strings.ReplaceAll(g.BootID, "-", "")
			}
			target := upgradeJournalStamp{Dev: 1, Ino: 3, Size: f.b.TargetAgentSize}
			proc := upgradeHelperProcess{pid: 42, start: 9, executable: target, digest: g.HelperSHA256}
			units := runningUpgradeUnits{process: proc, nodeProcess: proc, bootID: g.BootID, cgroupDevice: g.CgroupDevice, cgroupInode: g.CgroupInode}
			units.nodeProcess.pid = w.pid
			units.node.MainPID, units.helper.MainPID = w.pid, proc.pid
			units.node.invocation, units.node.started, units.node.changed = w.invocation, w.started, w.started+1
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := w.from
			observations, probes, reads := 0, 0, 0
			reader := nodeHealthReader{clock: func() (uint64, error) { return now, nil }, read: func(ctx context.Context, cursor string) ([]byte, error) {
				if cursor == "" {
					return encodeHealthJournal(t, rows[:1]), nil
				}
				reads++
				if cursor != w.cursor || observations != 1 || probes != 1 {
					t.Fatal("journal outside process samples")
				}
				if name == "canceled" {
					cancel()
				}
				return encodeHealthJournal(t, rows), nil
			}}
			b, err := reader.capture(ctx, g.BootID, hash(upgradeJSON(t, plan)))
			if err != nil {
				t.Fatal("baseline", err)
			}
			now = w.until
			switch name {
			case "plan":
				b.plan = hash([]byte("different plan"))
			case "previous_start":
				units.node.started = w.from - 1
			case "different_invocation":
				units.node.invocation = strings.Repeat("b", 32)
			case "exit":
				rows[3]["MESSAGE"] = "node agent failed: unavailable"
			case "expired":
				now = w.from + nodeHealthLimit
			}
			live := runningReportReview{
				observe: func(step context.Context, _ Plan, _ string) (runningUpgradeUnits, error) {
					if _, ok := step.Deadline(); !ok {
						t.Fatal("missing deadline")
					}
					observations++
					if observations == 2 {
						if name == "late" {
							now = w.from + nodeHealthLimit
						}
						if name == "process_drift" {
							units.nodeProcess.start++
						}
					}
					return units, nil
				},
				generation: func(_ context.Context, pid int) (hostruntime.GenerationObservation, error) {
					probes++
					if pid != proc.pid {
						t.Fatal("helper PID")
					}
					return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}, nil
				},
			}
			result, err := b.review(ctx, proof, plan, target, reader, live)
			if name == "stable" {
				if err != nil || result != g.SHA256() || observations != 2 || reads != 1 {
					t.Fatal("valid observation", observations, reads, err)
				}
			} else if err != ErrRecoveryRequired || result != "" {
				t.Fatal("released incomplete observation", err)
			}
			if (name == "expired" || name == "plan") && observations != 0 {
				t.Fatal("stale admission")
			}
			if (name == "process_drift" || name == "late") && observations != 2 {
				t.Fatal("missed final observation")
			}
		})
	}
}
