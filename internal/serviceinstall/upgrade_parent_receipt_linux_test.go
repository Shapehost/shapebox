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
		"exact", "unrelated_digest", "marker_agrees_with_wrong_digest", "missing_journal", "newer_attempt",
		"missing_receipt", "broken_stage_link", "missing_marker", "wrong_marker", "ack_reappeared",
		"owner_lost", "deadline", "changed_pin", "receipt_replaced", "marker_replaced",
	} {
		t.Run(fault, func(t *testing.T) {
			stage, pins, inv, report := publishedTerminalFixture(t)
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
			switch fault {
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
			err := readForwardReceipt(life, stage.data, plan, report, evidence, pinned)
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
