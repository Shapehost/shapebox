package serviceinstall

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// Exercise retirement against the published journal and marker, including
// the original descriptor held open by the writer until its work ends.
func publishedTerminalFixture(t *testing.T) (*terminalStage, upgradeJournalPins, upgradeInventory, upgradegrant.Terminal) {
	t.Helper()
	return publishedTerminalWithWitness(t, nil)
}

func publishedTerminalWithWitness(t *testing.T, witness *forwardWitness) (*terminalStage, upgradeJournalPins, upgradeInventory, upgradegrant.Terminal) {
	t.Helper()
	r, e := completionFixtureWithWitness(t, len(upgradegrant.CompletedStages()), witness)
	return publishCompletionFixture(t, r, e)
}

func publishCompletionFixture(t *testing.T, r *nodeStartRecord, e upgradeCompletionEvidence) (*terminalStage, upgradeJournalPins, upgradeInventory, upgradegrant.Terminal) {
	t.Helper()
	dir, err := os.Open(filepath.Join(r.data.Name(), terminalStageName))
	journalOK(t, err)
	t.Cleanup(func() { journalOK(t, dir.Close()) })
	stage, err := pinTerminalStage(r.data, dir)
	journalOK(t, err)
	pair, ok := upgradegrant.ParsePending(r.marker.raw)
	if !ok {
		t.Fatal("invalid fixture pending marker")
	}
	ack := upgradegrant.HeartbeatAck{Version: 1, Node: e.proof.NodeID, Invocation: strings.Repeat("a", 32), Sequence: 17, Generation: e.generation, Pending: pair}
	path := filepath.Join(r.data.Name(), "service-agent", nodeHealthAckName)
	journalOK(t, exclusive(path, upgradeJSON(t, ack), 0400))
	journalOK(t, os.Chown(path, int(UID), int(GID)))
	var st unix.Stat_t
	journalOK(t, unix.Lstat(path, &st))
	p := upgradegrant.Publication{Ack: ack, Device: uint64(st.Dev), Inode: st.Ino, ChangedSec: int64(st.Ctim.Sec), ChangedNsec: int64(st.Ctim.Nsec), Size: st.Size}
	report, err := r.complete(t.Context(), e, p, r.verify, (*os.File).Sync)
	journalOK(t, err)
	journalOK(t, r.publishTerminal(t.Context(), stage, p, report, r.verify, (*os.File).Sync))
	journalOK(t, r.close())
	pins := upgradeJournalPins{InstallIntentSHA256: hash(installIntentBytes(e.proof.Installed)), InstallReceiptSHA256: hash([]byte(e.initial.Completion)), HeadSHA256: report.Receipt}
	inv := upgradeInventory{NodeID: ack.Node, History: map[string]upgradeHistoricalProof{pins.InstallReceiptSHA256: e.proof}}
	return stage, pins, inv, report
}

func TestUpgradeTerminalRetirement(t *testing.T) {
	failure := map[string]int{"state_sync": 1, "stage_sync": 2, "cleanup_sync": 3}
	for _, name := range []string{
		"stable", "refused", "wrong_node", "wrong_plan", "wrong_receipt", "wrong_authorization", "wrong_outcome",
		"install_drift", "missing_history", "broken_chain", "journal_exchange", "reappeared", "replaced", "ack_reappeared", "canceled", "residue", "state_sync", "stage_sync", "cleanup_sync", "late_cancel",
	} {
		t.Run(name, func(t *testing.T) {
			stage, pins, inv, report := publishedTerminalFixture(t)
			node := inv.NodeID
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			state := filepath.Join(stage.data.Name(), "service-agent")
			marker := filepath.Join(state, upgradeReportMarkerName)
			residue := filepath.Join(stage.dir.Name(), "unrelated")
			raw := upgradeJSON(t, report)
			original, err := os.Stat(marker)
			journalOK(t, err)
			if name == "residue" {
				journalOK(t, exclusive(residue, []byte("retain"), 0600))
			}
			put := func(path string) {
				t.Helper()
				journalOK(t, exclusive(path, raw, 0400))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			completed := filepath.Join(stage.data.Name(), "service-upgrade", "0001-"+report.Plan, "completed.json")
			if name == "broken_chain" {
				journalOK(t, os.WriteFile(completed, []byte("{}"), 0600))
			}
			if name == "install_drift" {
				journalOK(t, os.WriteFile(filepath.Join(stage.data.Name(), "service-install", "complete.json"), []byte("{}"), 0600))
			}
			if name == "missing_history" {
				inv.History = nil
			}
			calls, syncs := 0, 0
			confirm := func(step context.Context) (upgradegrant.SettlementAck, error) {
				calls++
				if step.Err() != nil || calls != 1 || syncs != 0 {
					t.Fatal("unexpected confirmation")
				}
				ack := upgradegrant.SettlementAck{Node: node, Report: report}
				switch name {
				case "refused":
					return ack, ErrRecoveryRequired
				case "wrong_node":
					ack.Node = hash([]byte(node))[:32]
				case "wrong_plan":
					ack.Report.Plan = hash(nil)
				case "wrong_receipt":
					ack.Report.Receipt = hash(nil)
				case "wrong_authorization":
					ack.Report.Authorization = hash(nil)
				case "wrong_outcome":
					ack.Report.Outcome = "node_unverified"
				case "journal_exchange":
					body, err := os.ReadFile(completed)
					journalOK(t, err)
					journalOK(t, exclusive(completed+".new", body, 0600))
					journalOK(t, os.Rename(completed+".new", completed))
				case "replaced":
					put(marker + ".new")
					journalOK(t, os.Rename(marker+".new", marker))
					original, err = os.Stat(marker)
					journalOK(t, err)
				case "ack_reappeared":
					put(filepath.Join(state, nodeHealthAckName))
				case "canceled":
					cancel()
				}
				return ack, nil
			}
			syncFile := func(file *os.File) error {
				syncs++
				want := stage.dir.Name()
				if syncs == 1 {
					want = state
				}
				expected, err := os.Stat(want)
				journalOK(t, err)
				got, err := file.Stat()
				journalOK(t, err)
				if calls != 1 || syncs > 3 || !os.SameFile(expected, got) {
					t.Fatal("wrong sync order", syncs)
				}
				journalOK(t, file.Sync())
				if name == "reappeared" && syncs == 2 {
					put(marker)
				}
				if syncs == failure[name] {
					return ErrRecoveryRequired
				}
				if name == "late_cancel" && syncs == 3 {
					cancel()
				}
				return nil
			}
			err = retireUpgradeTerminal(ctx, stage, pins, inv, report, confirm, syncFile)
			if name == "stable" {
				journalOK(t, err)
			} else if err != ErrRecoveryRequired {
				t.Fatal("uncertain retirement accepted", err)
			}
			wantSyncs := failure[name]
			if name == "stable" || name == "late_cancel" {
				wantSyncs = 3
			}
			if name == "reappeared" {
				wantSyncs = 2
			}
			wantCalls := 1
			if name == "broken_chain" || name == "install_drift" || name == "missing_history" {
				wantCalls = 0
			}
			if name == "residue" {
				wantCalls = 0
				data, err := os.ReadFile(residue)
				journalOK(t, err)
				if string(data) != "retain" {
					t.Fatal("lost staging residue")
				}
			}
			if calls != wantCalls || syncs != wantSyncs {
				t.Fatal("unexpected confirmation or sync count", calls, syncs)
			}
			unchanged := func(path string) {
				t.Helper()
				got, err := os.Stat(path)
				journalOK(t, err)
				body, err := os.ReadFile(path)
				journalOK(t, err)
				if !os.SameFile(original, got) || !bytes.Equal(body, raw) {
					t.Fatal("lost original file")
				}
			}
			if syncs == 0 {
				unchanged(marker)
				return
			}
			if name == "reappeared" {
				unchanged(filepath.Join(stage.dir.Name(), "marker"))
				got, err := os.Stat(marker)
				journalOK(t, err)
				if os.SameFile(original, got) {
					t.Fatal("replacement lost")
				}
				return
			}
			if _, err := os.Lstat(marker); !os.IsNotExist(err) {
				t.Fatal("marker still present", err)
			}
			snapshot, err := scanUpgradeJournal(stage.data, nil)
			if syncs < 3 {
				if err != ErrRecoveryRequired {
					t.Fatal("accepted journal during uncertain retirement", err)
				}
				unchanged(filepath.Join(stage.dir.Name(), "marker"))
				return
			}
			journalOK(t, err)
			if !stage.intact() || len(snapshot.attempts) == 0 {
				t.Fatal("unexpected staging or journal contents")
			}
			last := snapshot.records[snapshot.attempts[len(snapshot.attempts)-1]]
			if !upgradeReport(report).matchesReceipt(last["receipt.json"]) {
				t.Fatal("retirement changed the receipt")
			}
		})
	}
}
