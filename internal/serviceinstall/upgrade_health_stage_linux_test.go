package serviceinstall

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestUpgradeHealthStage(t *testing.T) {
	for _, name := range []string{"stable", "plan", "previous_start", "different_invocation", "exit", "expired", "late", "process_drift", "canceled", "ack_stable", "ack_sequence", "ack_node", "ack_plan", "ack_authorization", "ack_invocation", "ack_generation", "ack_lost_lock", "ack_clock_back", "ack_marker_exchange", "ack_revoked"} {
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
			var result string
			if strings.HasPrefix(name, "ack_") {
				j := newUpgradeJournal(t, 0)
				journalOK(t, os.Chmod(j.data.Name(), 0700))
				ack := upgradegrant.HeartbeatAck{Version: 1, Node: proof.NodeID, Invocation: w.invocation, Sequence: 17, Generation: g.SHA256(), Pending: upgradegrant.Pending{Plan: b.plan, Authorization: plan.Binding.AuthorizationSHA256}}
				other := hash([]byte("other"))
				switch name {
				case "ack_sequence":
					ack.Sequence++
				case "ack_node":
					ack.Node = strings.Repeat("c", 32)
				case "ack_plan":
					ack.Pending.Plan = other
				case "ack_authorization":
					ack.Pending.Authorization = other
				case "ack_invocation":
					ack.Invocation = strings.Repeat("c", 32)
				case "ack_generation":
					ack.Generation = other
				case "ack_clock_back":
					finalSample := false
					reader.clock = func() (uint64, error) {
						if observations == 2 {
							if !finalSample {
								finalSample = true
								return now + 1, nil
							}
						}
						return now, nil
					}
				case "ack_lost_lock":
					observe := live.observe
					live.observe = func(step context.Context, p Plan, id string) (runningUpgradeUnits, error) {
						units, err := observe(step, p, id)
						if observations == 2 {
							journalOK(t, j.data.Close())
						}
						return units, err
					}
				}
				write := func(path string, raw []byte, mode os.FileMode) {
					t.Helper()
					journalOK(t, exclusive(path, raw, mode))
					journalOK(t, os.Chown(path, int(UID), int(GID)))
				}
				write(j.pending, upgradeJSON(t, ack.Pending), 0400)
				state := j.data.Name() + "/service-agent/"
				var attempt nodeHealthAttempt
				if name == "ack_stable" {
					pins, saved := stoppedFixture(t, ack.Node)
					pins.pending = ack.Pending
					write(state+"lock", nil, 0600)
					save := func(path string, sequence int64) {
						saved.Sequence = sequence
						raw := upgradeJSON(t, saved)
						defer clear(raw)
						write(path, raw, 0600)
					}
					save(state+"identity.json", ack.Sequence-1)
					attempt, err = captureUpgradeStart(ctx, j.data, pins, func(context.Context) (nodeHealthBaseline, error) { return b, nil })
					journalOK(t, err)
					save(state+"identity.new", ack.Sequence)
					journalOK(t, os.Rename(state+"identity.new", state+"identity.json"))
				} else {
					attempt = nodeHealthAttempt{b, 16, fixtureStartOrigin(t, j.data, ack.Node)}
				}
				write(state+nodeHealthAckName, upgradeJSON(t, ack), 0400)
				switch name {
				case "ack_marker_exchange":
					journalOK(t, exclusive(j.pending+".new", upgradeJSON(t, ack.Pending), 0400))
					journalOK(t, os.Chown(j.pending+".new", int(UID), int(GID)))
					journalOK(t, os.Rename(j.pending+".new", j.pending))
				case "ack_revoked":
					journalOK(t, os.Symlink("missing", j.data.Name()+"/service-agent/revoked.json"))
				}
				result, err = attempt.reviewAcknowledged(ctx, j.data, ack, proof, plan, target, reader, live)
			} else {
				result, err = b.review(ctx, proof, plan, target, reader, live)
			}
			if name == "stable" || name == "ack_stable" {
				if err != nil || result != g.SHA256() || observations != 2 || reads != 1 {
					t.Fatal("valid observation", observations, reads, err)
				}
			} else if err != ErrRecoveryRequired || result != "" {
				t.Fatal("released incomplete observation", err)
			}
			if (name == "expired" || name == "plan") && observations != 0 {
				t.Fatal("stale admission")
			}
			if (name == "process_drift" || name == "late" || name == "ack_clock_back") && observations != 2 {
				t.Fatal("missed final observation")
			}
		})
	}
}
