package serviceinstall

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"golang.org/x/sys/unix"
)

func TestReviewLegacyNode(t *testing.T) {
	for _, name := range []string{
		"stable", "unknown_source", "modern_source", "other_archive", "plan", "previous_start", "invocation", "plain", "short", "exit", "anchor",
		"expired", "late", "helper", "helper_invocation", "forwarding", "node_executable", "process_drift", "generation", "cgroup", "canceled",
		"receipt_observer_missing", "receipt_observer_error", "receipt_observer_historical", "receipt_observer_receipt", "receipt_observer_journal", "receipt_observer_dispatch", "receipt_observer_window", "receipt_observer_baseline", "receipt_observer_generation", "receipt_observer_late",
		"receipt_swap", "receipt_candidate", "receipt_missing_health", "receipt_inode", "receipt_generation", "receipt_target", "receipt_verified_at", "receipt_marker", "receipt_ack", "receipt_journal", "receipt_prior_plan", "receipt_intent_time", "receipt_altered_form", "receipt_lost_before", "receipt_lost_after", "receipt_receipt_sync", "receipt_receipt_dir", "receipt_late_marker", "receipt_late_cancel", "receipt_receipt_exchange", "receipt_process_drift",
		"restart_watch_anchor", "restart_watch_dispatch", "restart_watch_process", "restart_watch_generation", "restart_watch_journal", "restart_watch_expired", "restart_watch_receipt", "restart_watch_prefix", "restart_watch_form", "restart_watch_times", "restart_watch_retain", "restart_watch_late_marker", "restart_watch_late_cancel", "restart_watch_late_clock",
		"restart_swap", "restart_candidate", "restart_modern", "restart_marker", "restart_ack", "restart_revoked", "restart_lock", "restart_unlock", "restart_clock_regression", "restart_chain", "restart_early_start", "restart_dispatch", "restart_helper_drift", "restart_authority", "restart_late_marker", "restart_wait", "restart_timeout", "restart_cancel", "restart_late_authority", "restart_late_journal", "restart_late_clock",
	} {
		t.Run(name, func(t *testing.T) {
			f := newUpgradeFixture(t)
			f.e.Installed.Config.ResourceEnvelope = false
			f.e.Installed = sealFixture(f.e.Installed)
			f.b.FromPlanSHA256 = f.e.Installed.Digest
			f.e.Generation.ResourceEnvelope = nil
			f.b.GenerationSHA256 = f.e.Generation.SHA256()
			f.a.GenerationSHA256 = f.b.GenerationSHA256
			var data *os.File
			receipt := strings.HasPrefix(name, "receipt_")
			if receipt || strings.HasPrefix(name, "restart_") {
				data = legacyRestartData(t, f)
			}
			pins, catalog := legacyRestoreCatalog(t, f)
			source := legacyNodeSource{f.initial.ManifestSHA256, f.e.Installed.Agent.SHA256}
			var auth upgradeAuthorization
			if !canonicalUpgradeRecord(string(f.sign(t)), &auth) {
				t.Fatal("invalid fixture authorization")
			}
			plan := upgradeJournalPlan{1, f.b, auth}
			proof := upgradeHistoricalProof{f.e, f.now}
			g := proof.Generation
			g.CgroupInode++
			generation := g.SHA256()
			w, rows := healthJournalFixture()
			for _, row := range rows {
				row["_BOOT_ID"] = strings.ReplaceAll(g.BootID, "-", "")
			}
			const deferred = "Heartbeat accepted; qualification unavailable or awaiting recovery; continuing lifecycle reconciliation"
			rows[2]["MESSAGE"], rows[3]["MESSAGE"] = deferred, deferred
			node, helper, forwarding := expectedStoppedUnits(proof.Installed)
			proc := upgradeHelperProcess{pid: 42, start: 9, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}, digest: g.HelperSHA256}
			helper.MainPID = proc.pid
			verified := stoppedUpgradeUnits{
				node:    upgradeUnitObservation{ServiceState: node, changed: w.from - 300},
				helper:  upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, invocation: strings.Repeat("c", 32), started: w.from - 200, changed: w.from - 100},
				process: proc, bootID: g.BootID,
				meminfo: fmt.Sprintf("MemTotal: %d kB\n", proof.Host.MemoryTotalBytes/1024),
			}
			if proof.Installed.Forwarding != nil {
				verified.forwarding = upgradeUnitObservation{ServiceState: forwarding, changed: w.from - 400}
			}
			node.MainPID, node.ActiveState, node.SubState = w.pid, "active", "running"
			units := runningUpgradeUnits{
				node:   upgradeUnitObservation{ServiceState: node, control: nodeMemoryCgroup, changed: w.started + 1, started: w.started, invocation: w.invocation},
				helper: verified.helper, forwarding: verified.forwarding, process: proc, nodeProcess: proc,
				bootID: g.BootID, cgroupDevice: g.CgroupDevice, cgroupInode: g.CgroupInode,
			}
			units.nodeProcess.pid, units.nodeProcess.start = w.pid, proc.start+1
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := w.from
			observations, probes, reads := 0, 0, 0
			var returned []byte
			reader := nodeHealthReader{
				clock: func() (uint64, error) { return now, nil },
				read: func(step context.Context, cursor string) ([]byte, error) {
					if cursor == "" {
						return encodeHealthJournal(t, rows[:1]), nil
					}
					reads++
					if _, ok := step.Deadline(); !ok || cursor != w.cursor || observations != 1 {
						t.Fatal("journal outside bounded process samples")
					}
					if name == "canceled" {
						cancel()
					}
					returned = encodeHealthJournal(t, rows)
					if receipt {
						now++ // The verified end sample follows the read.
					}
					return returned, nil
				},
			}
			b, err := reader.capture(ctx, g.BootID, hash(upgradeJSON(t, plan)))
			if err != nil {
				t.Fatal("baseline", err)
			}
			now = w.until
			switch name {
			case "unknown_source":
				source = legacyNodeSource{}
			case "modern_source":
				pins.sourceWithoutCompat = false
			case "other_archive":
				source.manifest = plan.Binding.ManifestSHA256
			case "plan":
				b.plan = hash([]byte("other plan"))
			case "previous_start":
				units.node.started = w.from - 1
			case "invocation":
				units.node.invocation = strings.Repeat("b", 32)
			case "plain":
				rows[3]["MESSAGE"] = "Heartbeat accepted"
			case "short":
				rows[3]["__MONOTONIC_TIMESTAMP"] = "21999999"
			case "exit":
				rows[1]["MESSAGE"] = "Main process exited, code=exited"
			case "anchor":
				rows[0]["MESSAGE"] = "Changed anchor"
			case "expired":
				now = w.from + nodeHealthLimit
			case "helper":
				units.process.start++
			case "helper_invocation":
				units.helper.invocation = strings.Repeat("d", 32)
			case "forwarding":
				units.forwarding.changed++
			case "node_executable":
				units.nodeProcess.executable.Ino++
			case "generation":
				generation = proof.Generation.SHA256()
			case "cgroup":
				units.cgroupInode++
			}
			live := runningReportReview{
				observe: func(step context.Context, p Plan, digest string) (runningUpgradeUnits, error) {
					if _, ok := step.Deadline(); !ok || digest != proc.digest || p.Digest != proof.Installed.Digest {
						t.Fatal("unexpected service review")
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
				generation: func(step context.Context, pid int) (hostruntime.GenerationObservation, error) {
					if _, ok := step.Deadline(); !ok || pid != proc.pid {
						t.Fatal("unexpected generation probe")
					}
					probes++
					return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}, nil
				},
			}
			if data != nil {
				fault := strings.TrimPrefix(name, "restart_")
				if receipt {
					fault = "candidate"
					if name == "receipt_swap" {
						fault = "swap"
					}
				}
				n := 8
				if fault == "swap" {
					n = 6
				}
				r, stage, dir := legacyRestartWriter(t, f, n, data)
				in := upgradeCompletionInput{stage: stage, pins: pins, initial: f.initial}
				prepareRestoredReceipt(t, r, &in, proof, n)
				now = w.from
				starts, checks := 0, 0
				agent := filepath.Join(data.Name(), "service-agent")
				marker := func(file string) { journalOK(t, exclusive(filepath.Join(agent, file), []byte("retain"), 0600)) }
				changeJournal := func() {
					path := filepath.Join(dir, "rollback_intent.json")
					raw, e := os.ReadFile(path)
					journalOK(t, e)
					journalOK(t, exclusive(path+".new", raw, 0600))
					journalOK(t, os.Rename(path+".new", path))
				}
				switch fault {
				case "modern":
					in.pins.sourceWithoutCompat = false
				case "marker":
					marker(upgradeReportMarkerName)
				case "ack":
					marker(nodeHealthAckName)
				case "revoked":
					marker("revoked.json")
				case "unlock":
					journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
				case "lock":
					journalOK(t, data.Close())
				case "chain":
					changeJournal()
				}
				restart := legacyNodeRestart{verifiedAt: func() time.Time { return proof.IntentTime.Add(time.Minute) }, source: source, reader: reader, live: live,
					check: func(context.Context) error {
						checks++
						if fault == "authority" && checks == 2 || fault == "late_authority" && observations == 2 {
							return ErrRecoveryRequired
						}
						if fault == "late_journal" && observations == 2 {
							changeJournal()
						}
						if fault == "clock_regression" && observations == 2 {
							now = w.from + 1
						}
						if fault == "late_clock" && observations == 2 {
							now = w.from + nodeHealthLimit
						}
						return nil
					},
					stopped: func(context.Context, string, Plan) (stoppedUpgradeUnits, error) {
						sample := verified
						if receipt {
							now++ // Distinguish dispatch from the baseline.
						}
						if fault == "helper_drift" {
							sample.process.start++
						}
						if fault == "early_start" {
							now = w.started + 1
						}
						return sample, nil
					},
					start: func(step context.Context) error {
						starts++
						if _, ok := step.Deadline(); !ok || checks < 2 {
							t.Fatal("unprotected start")
						}
						if fault == "dispatch" {
							return ErrRecoveryRequired
						}
						if fault == "late_marker" {
							marker(upgradeReportMarkerName)
						}
						return nil
					},
					await: func(step context.Context) error {
						now = w.until
						switch fault {
						case "timeout":
							now = w.from + nodeHealthLimit
						case "cancel":
							cancel()
						case "wait":
							return ErrRecoveryRequired
						}
						return nil
					},
				}
				var pin coldObservationPin
				var reopen func(context.Context) (rollbackWitnessEvidence, error)
				var observation func() rollbackWitnessEvidence
				if name == "receipt_swap" || name == "receipt_candidate" || strings.HasPrefix(fault, "watch_") {
					restart.observer, observation = watchLegacyRestart(t, fault, r, in, proof, verified, units, w, rows, &starts, marker, cancel)
				}
				if name == "receipt_swap" || name == "receipt_candidate" {
					retain := restart.observer.retain
					restart.observer.retain = func(step context.Context, e rollbackWitnessEvidence) error {
						if err := retain(step, e); err != nil {
							return err
						}
						pin = coldRollbackObserver(t, step, f.e.NodeID, e)
						reopen = pin.load
						return nil
					}
				}
				run := func() (string, error) { return r.restartLegacy(ctx, in, proof, plan, verified, generation, restart) }
				got, e := run()
				var retained rollbackWitnessEvidence
				if observation != nil {
					retained = observation()
					if e != nil && r.verified != nil {
						t.Fatal("uncertain observer released health")
					}
				}
				if fault == "swap" || fault == "candidate" {
					if e != nil || got != generation || observations != 2 || reads != 1 || probes != 1 {
						t.Fatal("missing source health", e, checks, starts, observations)
					}
				} else if got != "" || e != ErrRecoveryRequired {
					t.Fatal("accepted uncertain start", e)
				}
				if receipt {
					// Simulate a reader reusing its byte buffer after the restart.
					clear(returned)
					window := w
					window.bootID = g.BootID
					window.until++
					expected := rollbackWitnessEvidence{
						historical: string(upgradeJSON(t, proof)), dispatch: w.from + 1,
						generation: generation, journal: string(encodeHealthJournal(t, rows)),
						window: window, baseline: b,
					}
					if observation != nil {
						if r.verified == nil || retained.receipt == "" || retained != r.verified.evidence {
							t.Fatal("independent observation disagrees with writer")
						}
						expected.receipt = retained.receipt
						if expected != retained {
							t.Fatal("observer lost original restart events")
						}
						expected = retained
					}
					expected = testRestoredReceipt(t, strings.TrimPrefix(name, "receipt_"), r, in, proof, plan, dir, live, expected, reopen)
					if name == "receipt_swap" || name == "receipt_candidate" {
						t.Run("signed_replay", func(t *testing.T) {

							testCapturedRollback(t, data, f, catalog, expected, pin)
						})
					}
				}
				want := 1
				switch fault {
				case "watch_anchor", "watch_dispatch", "watch_receipt", "watch_prefix", "watch_form", "watch_times", "modern", "marker", "ack", "revoked", "lock", "unlock", "chain", "helper_drift", "authority":
					want = 0
				}
				if got, e := run(); e != ErrRecoveryRequired || got != "" || starts != want || !r.nodeAttempted {
					t.Fatal("unexpected dispatch count", starts, want)
				}
				return
			}
			got, err := b.reviewLegacy(ctx, source, pins, f.initial, proof, plan, verified, generation, reader, live, nil)
			if (name == "unknown_source" || name == "modern_source" || name == "other_archive") && (observations != 0 || probes != 0 || reads != 0) {
				t.Fatal("unapproved source reached process or heartbeat review")
			}
			if name == "stable" {
				if err != nil || got != generation || observations != 2 || probes != 1 || reads != 1 {
					t.Fatal("lost verified generation", err, observations, probes, reads)
				}
			} else if err != ErrRecoveryRequired || got != "" {
				t.Fatal("accepted uncertain source node", err)
			}
		})
	}
}
