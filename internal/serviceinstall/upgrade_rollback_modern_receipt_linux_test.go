package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

type testRollbackSelector struct {
	reg    upgradegrant.RollbackHeartbeatRegistration
	intact bool
	retire func(upgradegrant.RollbackReceipt) error
}

func (s *testRollbackSelector) Registration() upgradegrant.RollbackHeartbeatRegistration {
	return s.reg
}
func (s *testRollbackSelector) Intact() bool                                { return s.intact }
func (s *testRollbackSelector) Retire(r upgradegrant.RollbackReceipt) error { return s.retire(r) }

func TestModernRollbackReceipt(t *testing.T) {
	for _, fault := range []string{"swap", "helper", "no_confirmation", "source", "registration", "invocation", "window", "legacy", "selector", "marker", "ack", "observer", "file_sync", "directory_sync", "late_ack", "late_marker", "late_selector", "late_observer", "retire"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
				f.e.CertificateExpires = time.Now().UTC().Truncate(time.Second).Add(time.Hour)
			})
			n := 8
			if fault == "swap" {
				n = 6
			}
			data := c.j.data
			prior, tail := interruptedUpgradeFixture(t, c.f, n)
			proof := tail.Proof
			pins, err := c.s.initialPins(ctx, upgradeSnapshot{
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
			state, err := files.open(data, "service-agent", true)
			journalOK(t, err)
			defer state.Close()
			agent := files.stamps[state.Name()]
			g := proof.Generation
			g.CgroupInode++
			w, rows := healthJournalFixture()
			w.bootID = g.BootID
			for _, row := range rows {
				row["_BOOT_ID"] = strings.ReplaceAll(g.BootID, "-", "")
			}
			rows[2]["MESSAGE"] = "Controlled node startup awaiting installer verification"
			journal := encodeHealthJournal(t, rows)
			proc := upgradeHelperProcess{pid: 42, start: 9, executable: upgradeJournalStamp{Dev: 1, Ino: 2, Size: 3}, digest: g.HelperSHA256}
			units := runningUpgradeUnits{bootID: g.BootID, cgroupDevice: g.CgroupDevice, cgroupInode: g.CgroupInode, process: proc, nodeProcess: proc,
				node:   upgradeUnitObservation{ServiceState: ServiceState{MainPID: w.pid}, changed: w.started + 1, started: w.started, invocation: w.invocation},
				helper: upgradeUnitObservation{ServiceState: ServiceState{MainPID: proc.pid}},
			}
			units.nodeProcess.pid, units.nodeProcess.start = w.pid, proc.start+1
			live := runningReportReview{
				observe: func(context.Context, Plan, string) (runningUpgradeUnits, error) { return units, nil },
				generation: func(context.Context, int) (hostruntime.GenerationObservation, error) {
					return hostruntime.GenerationObservation{Version: 1, Scope: "generation_observation", Generation: g, SHA256: g.SHA256()}, nil
				},
			}
			reg := upgradegrant.RollbackHeartbeatRegistration{
				Node: proof.NodeID, Certificate: [32]byte{1}, Expires: proof.CertificateExpires, Sequence: 15,
				Generation: g.SHA256(), SourceGeneration: proof.Generation.SHA256(),
				Binding:          upgradegrant.ReplayBinding{FromReceiptSHA256: proof.HeadReceiptSHA256, PlanSHA256: tail.Reviewed, AuthorizationSHA256: plan.Binding.AuthorizationSHA256},
				IssuerHeadSHA256: hash([]byte(c.rows[len(c.rows)-1])), RollbackIntentSHA256: hash([]byte(r.journal.records[tail.Directory]["rollback_intent.json"])),
				Intent: proof.IntentTime, RollbackIntent: r.intentAt,
			}
			hold := modernRollbackHold{
				baseline: nodeHealthBaseline{bootID: w.bootID, plan: tail.Reviewed, cursor: w.cursor, digest: anchorDigest(journal), from: w.from},
				dispatch: w.from, attempted: true, units: units, window: w, journal: string(journal),
				confirmation: upgradegrant.RollbackHeartbeatConfirmation{Registration: reg, Invocation: w.invocation, AcceptedAt: time.Now().UTC()},
			}
			r.nodeAttempted = true
			switch fault {
			case "no_confirmation":
				hold.confirmation = upgradegrant.RollbackHeartbeatConfirmation{}
			case "source":
				source.manifest = plan.Binding.ManifestSHA256
			case "registration":
				reg.Sequence++
			case "invocation":
				hold.units.node.invocation = strings.Repeat("b", 32)
			case "window":
				hold.window.started++
			}
			retained, err := r.modernHealth(in, proof, plan, source, agent, &hold, time.Now().UTC(), reg)
			switch fault {
			case "no_confirmation", "source", "registration", "invocation", "window":
				if err != ErrRecoveryRequired || r.verified != nil || retained != (rollbackWitnessEvidence{}) {
					t.Fatal("unverified health accepted")
				}
				return
			}
			journalOK(t, err)
			syncs, retirements := 0, 0
			selector := &testRollbackSelector{reg: reg, intact: true, retire: func(receipt upgradegrant.RollbackReceipt) error {
				retirements++
				raw, e := os.ReadFile(filepath.Join(dir, "receipt.json"))
				journalOK(t, e)
				if syncs != 2 || string(raw) != retained.receipt || string(upgradeJSON(t, receipt)) != string(raw) {
					t.Fatal("premature retirement or wrong receipt")
				}
				if fault == "retire" {
					return ErrRecoveryRequired
				}
				return nil
			}}
			marker := func(name string) { journalOK(t, exclusive(filepath.Join(state.Name(), name), []byte("retain"), 0600)) }
			switch fault {
			case "selector":
				selector.reg.Sequence++
			case "marker":
				marker(upgradeReportMarkerName)
			case "ack":
				marker(nodeHealthAckName)
			}
			observe := func(context.Context) (rollbackWitnessEvidence, error) {
				e := retained
				if fault == "observer" || fault == "late_observer" && syncs == 2 {
					e.confirmation.Registration.Sequence++
				}
				return e, nil
			}
			check := func(context.Context) error { return nil }
			syncFile := func(f *os.File) error {
				syncs++
				journalOK(t, f.Sync())
				if syncs == 1 && fault == "file_sync" || syncs == 2 && fault == "directory_sync" {
					return ErrRecoveryRequired
				}
				if syncs == 2 {
					switch fault {
					case "late_marker":
						marker(upgradeReportMarkerName)
					case "late_ack":
						marker(nodeHealthAckName)
					case "late_selector":
						selector.intact = false
					}
				}
				return nil
			}
			record := func() error {
				return r.recordModernRollback(ctx, in, proof, plan, live, observe, check, syncFile, source, selector)
			}
			if fault == "legacy" {
				err = r.recordRolledBack(ctx, in, proof, plan, live, observe, check, syncFile)
			} else {
				err = record()
			}
			if fault == "swap" || fault == "helper" {
				journalOK(t, err)
			} else if err != ErrRecoveryRequired {
				t.Fatal("uncertain receipt accepted")
			}
			if !r.consumed || record() != ErrRecoveryRequired {
				t.Fatal("publication retried")
			}
			want := map[string]int{"swap": 2, "helper": 2, "retire": 2, "file_sync": 1, "directory_sync": 2, "late_marker": 2, "late_ack": 2, "late_observer": 2, "late_selector": 2}[fault]
			retired := fault == "swap" || fault == "helper" || fault == "retire"
			if syncs != want || retirements > 1 || (retirements == 1) != retired {
				t.Fatal("unexpected sync or retirement", syncs, retirements)
			}
		})
	}
}
