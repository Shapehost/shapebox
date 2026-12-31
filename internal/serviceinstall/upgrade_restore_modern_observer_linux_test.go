package serviceinstall

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type modernObserverFixture struct {
	state        restoredObserverState
	r            *restoredSwap
	in           upgradeCompletionInput
	proof        upgradeHistoricalProof
	plan         upgradeJournalPlan
	source       modernNodeSource
	agent        upgradeJournalStamp
	reg          upgradegrant.RollbackHeartbeatRegistration
	helper       stoppedUpgradeUnits
	units        runningUpgradeUnits
	window       nodeJournalWindow
	rows         []map[string]string
	dir, attempt string
	records      map[string]string
	evidence     upgradeCompletionEvidence
}

func newModernObserverFixture(t *testing.T, c lockedCatalogFixture, n int) modernObserverFixture {
	t.Helper()
	data := c.j.data
	prior, tail := interruptedUpgradeFixture(t, c.f, n)
	proof := tail.Proof
	pins, err := c.s.initialPins(t.Context(), upgradeSnapshot{
		InstallIntentSHA256:  hash(installIntentBytes(proof.Installed)),
		InstallReceiptSHA256: c.f.b.FromReceiptSHA256,
	})
	journalOK(t, err)
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) {
		t.Fatal("plan")
	}
	r, stage, dir := legacyRestartWriter(t, c.f, n, data)
	in := upgradeCompletionInput{stage: stage, pins: pins, reviewed: tail.Reviewed, settled: prior, initial: c.f.initial}
	prepareRestoredReceipt(t, r, &in, proof, n)
	source := modernNodeSource{pins.manifestSHA256, proof.Installed.Agent.SHA256}
	files := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	observerData, err := os.Open(data.Name())
	journalOK(t, err)
	t.Cleanup(func() { observerData.Close() })
	state, err := files.open(observerData, "service-agent", true)
	journalOK(t, err)
	t.Cleanup(func() { state.Close() })
	agent := files.stamps[state.Name()]
	g := proof.Generation
	g.CgroupInode++
	w, rows := healthJournalFixture()
	w.bootID = g.BootID
	for _, row := range rows {
		row["_BOOT_ID"] = strings.ReplaceAll(g.BootID, "-", "")
	}
	rows[2]["MESSAGE"] = "Controlled node startup awaiting installer verification"

	node, helper, forwarding := expectedStoppedUnits(proof.Installed)
	proc := upgradeHelperProcess{pid: 42, start: 9, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}, digest: g.HelperSHA256}
	helper.MainPID = proc.pid
	stopped := stoppedUpgradeUnits{
		node:    upgradeUnitObservation{ServiceState: node, changed: w.from - 300},
		helper:  upgradeUnitObservation{ServiceState: helper, control: helperMemoryCgroup, invocation: strings.Repeat("c", 32), started: w.from - 200, changed: w.from - 100},
		process: proc, bootID: g.BootID,
		meminfo:    fmt.Sprintf("MemTotal: %d kB\n", proof.Host.MemoryTotalBytes/1024),
		nodeMemory: "MainPID=0\nControlGroup=" + nodeMemoryCgroup + "\nMemoryMax=268435456\nMemorySwapMax=0\n",
	}
	if proof.Installed.Forwarding != nil {
		stopped.forwarding = upgradeUnitObservation{ServiceState: forwarding, changed: w.from - 400}
	}
	node.MainPID, node.ActiveState, node.SubState = w.pid, "active", "running"
	units := runningUpgradeUnits{
		node:   upgradeUnitObservation{ServiceState: node, control: nodeMemoryCgroup, changed: w.started + 1, started: w.started, invocation: w.invocation},
		helper: stopped.helper, forwarding: stopped.forwarding, process: proc, nodeProcess: proc,
		bootID: g.BootID, cgroupDevice: g.CgroupDevice, cgroupInode: g.CgroupInode, nodeInode: 44, supervisorInode: 45,
	}
	units.nodeProcess.pid, units.nodeProcess.start = w.pid, proc.start+1
	reg := upgradegrant.RollbackHeartbeatRegistration{
		Node: proof.NodeID, Certificate: [32]byte{1}, Expires: proof.CertificateExpires, Sequence: 15,
		Generation: g.SHA256(), SourceGeneration: proof.Generation.SHA256(),
		Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: proof.HeadReceiptSHA256, PlanSHA256: tail.Reviewed, AuthorizationSHA256: plan.Binding.AuthorizationSHA256},
		IssuerHeadSHA256: hash([]byte(c.rows[len(c.rows)-1])), RollbackIntentSHA256: hash([]byte(r.journal.records[tail.Directory]["rollback_intent.json"])),
		Intent: proof.IntentTime, RollbackIntent: r.intentAt,
	}

	return modernObserverFixture{state: restoredObserverState{observerData, state}, r: r, in: in, proof: proof, plan: plan, source: source, agent: agent, reg: reg, helper: stopped, units: units, window: w, rows: rows, dir: dir, attempt: tail.Directory, records: r.journal.records[tail.Directory],
		evidence: upgradeCompletionEvidence{pins: pins, proof: proof, initial: in.initial, target: in.target, forms: r.forms,
			times: append(in.prior[:len(in.prior):len(in.prior)], r.intentAt), generation: reg.Generation},
	}
}

// Build the writer's exact receipt separately. Neither its journal window
// nor its confirmation is an input to the observer's live measurements.
func TestModernRestartObserver(t *testing.T) {
	for _, fault := range []string{"swap", "helper", "missing_data", "missing_agent", "wrong_root", "dangling_marker", "ack", "source", "missing_operator", "registration", "rollback_intent", "attempt", "clock", "operator_error", "wrong_sequence", "wrong_invocation", "future", "process", "helper_drift", "generation", "journal", "expired", "writer_receipt", "writer_journal", "writer_operator", "writer_window", "writer_process", "retain", "late_cancel", "late_clock", "missing_guard", "guard_capture", "guard_start", "guard_operator", "guard_before_retain", "guard_retain"} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
				f.e.CertificateExpires = time.Now().UTC().Truncate(time.Second).Add(time.Hour)
			})
			n := 8
			if fault == "swap" {
				n = 6
			}
			f := newModernObserverFixture(t, c, n)
			r, in, proof, plan, source, agent := f.r, f.in, f.proof, f.plan, f.source, f.agent
			reg, stopped, units, w, rows := f.reg, f.helper, f.units, f.window, f.rows
			g := proof.Generation
			g.CgroupInode = units.cgroupInode
			proc := stopped.process
			journal := encodeHealthJournal(t, rows)
			hold := modernRollbackHold{
				baseline: nodeHealthBaseline{bootID: w.bootID, plan: in.reviewed, cursor: w.cursor, digest: anchorDigest(journal), from: w.from},
				dispatch: w.from, attempted: true, units: units, window: w, journal: string(journal),
				confirmation: upgradegrant.RollbackHeartbeatConfirmation{Registration: reg, Invocation: w.invocation, AcceptedAt: time.Now().UTC()},
			}

			r.nodeAttempted = true
			at := time.Now().UTC()
			writer, err := r.modernHealth(in, proof, plan, source, agent, &hold, at, reg)
			journalOK(t, err)
			now := w.from - 1
			var calls, observations, reads, probes, writes int
			var retained rollbackWitnessEvidence
			var guardLost bool
			observer := modernRestartObserver{state: f.state,
				liveGuard: func(context.Context) error {
					if guardLost {
						return ErrRecoveryRequired
					}
					return nil
				},
				source: source, registration: reg, helper: stopped,
				records: f.records, evidence: f.evidence,
				reader: nodeHealthReader{
					clock: func() (uint64, error) { return now, nil },
					read: func(step context.Context, cursor string) ([]byte, error) {
						if cursor == "" {
							guardLost = fault == "guard_capture"
							return encodeHealthJournal(t, rows[:1]), nil
						}
						if cursor != w.cursor || observations != 1 || step.Err() != nil {
							t.Fatal("journal outside process samples")
						}
						reads++
						if fault == "helper" || fault == "writer_journal" {
							return cursorFirstJournal(t, rows), nil
						}
						return encodeHealthJournal(t, rows), nil
					},
				},
				live: runningReportReview{
					observe: func(_ context.Context, _ Plan, digest string) (runningUpgradeUnits, error) {
						if digest != proc.digest {
							t.Fatal("different executable")
						}
						observations++
						sample := units
						if fault == "process" && observations == 2 {
							sample.nodeProcess.start++
						}
						if fault == "helper_drift" {
							sample.helper.invocation = strings.Repeat("b", 32)
						}
						return sample, nil
					},
					generation: func(_ context.Context, pid int) (hostruntime.GenerationObservation, error) {
						probes++
						if pid != proc.pid {
							t.Fatal("wrong helper PID")
						}
						sample := g
						if fault == "generation" {
							sample.WorkspaceInode++
						}
						return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: sample, SHA256: sample.SHA256()}, nil
					},
				},
				operator: func(step context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) {
					calls++
					if step.Err() != nil || calls > 1 || observations != 1 || probes != 1 {
						t.Fatal("unexpected operator read")
					}
					c := hold.confirmation
					switch fault {
					case "guard_operator":
						guardLost = true
					case "operator_error":
						return c, ErrRecoveryRequired
					case "wrong_sequence":
						c.Registration.Sequence++
					case "wrong_invocation":
						c.Invocation = strings.Repeat("d", 32)
					case "future":
						c.AcceptedAt = time.Now().UTC().Add(time.Minute)
					}
					return c, nil
				},
				retain: func(_ context.Context, e rollbackWitnessEvidence) error {
					writes++
					if writes != 1 || e != writer || calls != 1 || observations != 2 || reads != 1 || probes != 1 {
						t.Fatal("unexpected retention or missing independent samples")
					}
					switch fault {
					case "guard_retain":
						guardLost = true
					case "retain":
						return ErrRecoveryRequired
					case "late_cancel":
						cancel()
					case "late_clock":
						now += nodeHealthLimit
					}
					retained = e
					return nil
				},
			}
			switch fault {
			case "missing_guard":
				observer.liveGuard = nil
			case "missing_data":
				observer.state.data = nil
			case "missing_agent":
				observer.state.agent = nil
			case "wrong_root":
				observer.evidence.proof.Host.DataInode++
			case "dangling_marker":
				journalOK(t, os.Symlink("missing", f.state.agent.Name()+"/"+upgradeReportMarkerName))
			case "ack":
				journalOK(t, os.WriteFile(f.state.agent.Name()+"/"+nodeHealthAckName, []byte("ack"), 0600))
			case "source":
				observer.source.agent = hash(nil)
			case "missing_operator":
				observer.operator = nil
			case "registration":
				observer.registration.Binding.PlanSHA256 = hash(nil)
			case "rollback_intent":
				observer.registration.RollbackIntentSHA256 = hash(nil)
			}
			o, err := observer.begin(ctx)
			switch fault {
			case "missing_guard", "guard_capture", "missing_data", "missing_agent", "wrong_root", "dangling_marker", "ack", "source", "missing_operator", "registration", "rollback_intent":
				if err != ErrRecoveryRequired || o != nil || writes != 0 {
					t.Fatal("invalid baseline accepted")
				}
				return
			}
			journalOK(t, err)
			if fault == "attempt" {
				in.target.Ino++
			}
			if o.matchesAttempt(r, in, f.attempt) != (fault != "attempt") {
				t.Fatal("incorrect attempt selection")
			}
			if fault == "attempt" {
				return
			}
			now = w.from + 1
			if fault == "clock" {
				now = w.from - 2
			}
			if fault == "guard_start" {
				guardLost = true
				if o.beforeStart(ctx, w.from) || o.record.dispatch != 0 {
					t.Fatal("released dispatch after loss of protection")
				}
				return
			}
			if o.beforeStart(ctx, w.from) != (fault != "clock") {
				t.Fatal("incorrect dispatch")
			}
			if fault == "clock" {
				return
			}
			now = w.until + 1
			if fault == "journal" {
				rows[3]["MESSAGE"] = "Main process exited, code=exited"
			}
			if fault == "writer_journal" {
				// Individually valid, but absent from the writer's rows.
				rows[3]["__REALTIME_TIMESTAMP"] = "123456789"
			}
			if fault == "expired" {
				now = w.from + nodeHealthLimit
			}
			err = o.review(ctx)
			switch fault {
			case "guard_operator", "operator_error", "wrong_sequence", "wrong_invocation", "future", "process", "helper_drift", "generation", "journal", "expired":
				if err != ErrRecoveryRequired || writes != 0 || o.review(ctx) != ErrRecoveryRequired {
					t.Fatal("uncertain review accepted or repeated")
				}
				return
			}
			journalOK(t, err)
			switch fault {
			case "guard_before_retain":
				guardLost = true
			case "writer_receipt":
				writer.receipt += " "
			case "writer_operator":
				writer.confirmation.Registration.Sequence++
			case "writer_window":
				writer.window.until = now + 1
			case "writer_process":
				units.nodeProcess.start++
			}
			err = o.finish(ctx, at, writer, units)
			switch fault {
			case "swap", "helper":
				if err != nil || writes != 1 || retained != writer {
					t.Fatal("missing verified observation", err)
				}
				if o.finish(ctx, at, writer, units) != ErrRecoveryRequired || writes != 1 {
					t.Fatal("repeated retention")
				}
			case "guard_retain", "retain", "late_cancel", "late_clock":
				if err != ErrRecoveryRequired || writes != 1 {
					t.Fatal("uncertain retention accepted")
				}
			default:
				if err != ErrRecoveryRequired || writes != 0 {
					t.Fatal("inconsistent evidence retained")
				}
			}
		})
	}
}
