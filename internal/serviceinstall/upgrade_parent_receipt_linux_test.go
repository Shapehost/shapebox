package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Start with the actual writer's completed attempt and published marker.
// A well-formed child reply alone cannot identify the durable receipt.
func TestInstalledParentForwardReceipt(t *testing.T) {
	for _, fault := range []string{
		"exact", "missing_wait", "future_completion", "extra_prior", "changed_time", "changed_install", "replaced_prefix", "unrelated_digest", "marker_agrees_with_wrong_digest", "missing_journal", "newer_attempt",
		"missing_receipt", "broken_stage_link", "missing_marker", "wrong_marker", "ack_reappeared",
		"owner_lost", "deadline", "changed_pin", "receipt_replaced", "marker_replaced",
	} {
		t.Run(fault, func(t *testing.T) {
			var witness forwardWitness
			stage, pins, inv, report := publishedTerminalWithWitness(t, &witness)
			evidence := inv.History[pins.InstallReceiptSHA256].upgradePlanEvidence
			root := stage.data.Name()
			journal := filepath.Join(root, "service-upgrade")
			dir := filepath.Join(journal, "0001-"+report.Plan)
			receipt := filepath.Join(dir, "receipt.json")
			state := filepath.Join(root, "service-agent")
			marker := filepath.Join(state, upgradeReportMarkerName)
			read := func(path string) []byte {
				t.Helper()
				raw, err := os.ReadFile(path)
				journalOK(t, err)
				return raw
			}
			plan := string(read(filepath.Join(dir, "plan.json")))
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			forward, stop := context.WithCancel(ctx)
			defer stop()
			scope := upgradeLaunchScope{reviewed: report.Plan, node: inv.NodeID, observation: hash(upgradeJSON(t, evidence))}
			life := &installedLifetime{ctx: ctx, forward: forward, cancel: cancel, scope: scope, lost: make(chan struct{})}
			replaceMarker := func(raw []byte) {
				t.Helper()
				journalOK(t, exclusive(marker+".next", raw, 0400))
				journalOK(t, os.Chown(marker+".next", int(UID), int(GID)))
				journalOK(t, os.Rename(marker+".next", marker))
			}
			other := report
			other.Receipt = hash([]byte("unrelated completed attempt"))
			if !scope.confirms(plan, other) || other == report {
				t.Fatal("negative control must pass the launch scope comparison")
			}
			// The writer fixture emits thirteen stages one second apart.
			// Accept equality with the parent's independent observation.
			life.waitedAt = inv.History[pins.InstallReceiptSHA256].IntentTime.Add(12 * time.Second)
			switch fault {
			case "missing_wait":
				life.waitedAt = time.Time{}
			case "future_completion":
				var next upgradeJournalReceipt
				journalOK(t, decode(read(receipt), &next))
				times := next.Completion.StageTimes
				times[len(times)-1] = life.waitedAt.Add(time.Nanosecond)
				raw := upgradeJSON(t, next)
				report.Receipt = hash(raw)
				journalOK(t, os.WriteFile(receipt, raw, 0600))
				replaceMarker(upgradeJSON(t, report))
				// The marker, reply, witness and stage links still agree.
				r := upgradeReport(report)
				snapshot, err := scanUpgradeJournal(stage.data, &r)
				journalOK(t, err)
				if !witness.matches(root, snapshot, evidence) || !snapshot.matchesForwardReceipt(plan, r, evidence, life.waitedAt.Add(time.Nanosecond)) {
					t.Fatal("future receipt failed an unrelated comparison")
				}
			case "changed_time":
				witness.times[7] = witness.times[7].Add(time.Nanosecond)
			case "changed_install", "replaced_prefix":
				path := filepath.Join(root, "service-install", "intent.json")
				if fault == "replaced_prefix" {
					path = filepath.Join(dir, "helper_verified.json")
				}
				// Byte-identical replacement before either parent scan is
				// visible only to the observer that saw the original inode.
				journalOK(t, exclusive(path+".new", read(path), 0600))
				journalOK(t, os.Rename(path+".new", path))
			case "extra_prior":
				journalOK(t, os.Rename(dir, filepath.Join(journal, "0002-"+report.Plan)))
				prior := filepath.Join(journal, "0001-"+hash(nil))
				journalOK(t, os.Mkdir(prior, 0700))
				journalOK(t, exclusive(filepath.Join(prior, "receipt.json"), read(filepath.Join(root, "service-install", "complete.json")), 0600))
			case "unrelated_digest":
				report = other
			case "marker_agrees_with_wrong_digest":
				report = other
				replaceMarker(upgradeJSON(t, report))
			case "missing_journal":
				journalOK(t, os.Rename(journal, journal+".saved"))
			case "newer_attempt":
				journalOK(t, os.Mkdir(filepath.Join(journal, "0002-"+hash(nil)), 0700))
			case "missing_receipt":
				journalOK(t, os.Remove(receipt))
			case "broken_stage_link":
				path := filepath.Join(dir, nodeVerifiedName)
				var link upgradeJournalStage
				journalOK(t, decode(read(path), &link))
				link.PreviousSHA256 = hash(nil)
				journalOK(t, os.WriteFile(path, upgradeJSON(t, link), 0600))
			case "missing_marker":
				journalOK(t, os.Remove(marker))
			case "wrong_marker":
				replaceMarker(upgradeJSON(t, other))
			case "ack_reappeared":
				journalOK(t, exclusive(filepath.Join(state, nodeHealthAckName), []byte("retain"), 0400))
			}
			checks, guards := 0, 0
			life.check = func(context.Context) error {
				checks++
				if checks == 2 {
					switch fault {
					case "owner_lost":
						return ErrRecoveryRequired
					case "deadline":
						stop()
					case "receipt_replaced":
						journalOK(t, exclusive(receipt+".next", read(receipt), 0600))
						journalOK(t, os.Rename(receipt+".next", receipt))
					case "marker_replaced":
						replaceMarker(read(marker))
					}
				}
				return nil
			}
			pinned := func() bool {
				guards++
				return fault != "changed_pin" || guards == 1
			}
			err := readForwardReceipt(life, stage.data, plan, report, evidence, witness, pinned)
			if fault == "exact" {
				journalOK(t, err)
				if checks < 2 || guards < 2 || hash(read(receipt)) != report.Receipt || string(read(marker)) != string(upgradeJSON(t, report)) {
					t.Fatal("missing guarded comparison or modified evidence", checks, guards)
				}
			} else if err != ErrRecoveryRequired {
				t.Fatal("accepted uncertain parent readback", err)
			}
		})
	}
}

// Observe actual appends before the writer publishes the terminal records.
// This standalone observer exercises the journal handoff without claiming
// an installed fleet lease, file roots or a socket exchange.
func observeForwardFixture(t *testing.T, data *os.File, reviewed string, proof upgradeHistoricalProof, dst *forwardWitness) func(string) {
	t.Helper()
	ctx := t.Context()
	files := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
	agent, err := files.open(data, "service-agent", true)
	journalOK(t, err)
	t.Cleanup(func() { journalOK(t, agent.Close()) })
	identity := filepath.Join(agent.Name(), upgradeIdentityName)
	journalOK(t, exclusive(identity, []byte("identity"), 0600))
	journalOK(t, os.Chown(identity, int(UID), int(GID)))
	index := -1
	guard := func(_ context.Context, stopped bool) error {
		if stopped != (index >= 2) {
			t.Fatal("incorrect stopped guard at stage", index)
		}
		return nil
	}
	o, err := newStageObserver(restoredObserverState{data, agent}, reviewed, string(upgradeJSON(t, proof.upgradePlanEvidence)), guard)
	journalOK(t, err)
	o.now = func() time.Time {
		return proof.IntentTime.Add(time.Duration(max(index, 0)) * time.Second)
	}
	return func(stage string) {
		t.Helper()
		if stage != "helper_verified" {
			_, err := o.sample(ctx, stage)
			journalOK(t, err)
			if stage == "swapped" {
				_, err = o.boundaryAt(ctx, "candidate", 0)
				journalOK(t, err)
			}
			index++
			return
		}
		o.mu.Lock()
		verified := o.verifyForwardAppend(ctx)
		o.mu.Unlock()
		if !verified || o.handoffForward(ctx, dst) != ErrRecoveryRequired || dst.journal != nil {
			t.Fatal("missing verification or premature handoff")
		}
		o.retire()
		if !o.forwardDone(ctx, true) {
			t.Fatal("forward observer did not retire")
		}
		journalOK(t, o.handoffForward(ctx, dst))
		if len(dst.times) != 8 || &dst.times[0] == &o.times[0] || dst.journal != o.journal {
			t.Fatal("lost journal or shared timestamps")
		}
		if _, err := o.result(); err != ErrRecoveryRequired {
			t.Fatal("retirement released rollback evidence")
		}
	}
}
