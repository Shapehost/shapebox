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

func TestUpgradeTerminalPublication(t *testing.T) {
	failAt := map[string]int{
		"file_sync": 1, "stage_sync": 2, "exchange_state_sync": 3, "exchange_stage_sync": 4,
		"retire_state_sync": 5, "retire_stage_sync": 6, "cleanup_sync": 7,
	}
	for _, name := range []string{
		"stable", "stage_residue", "publication", "receipt", "missing_ack", "ack_temp", "lost_authority",
		"pending_exchange", "ack_exchange", "terminal_exchange", "late_cancel",
		"file_sync", "stage_sync", "exchange_state_sync", "exchange_stage_sync",
		"retire_state_sync", "retire_stage_sync", "cleanup_sync",
	} {
		t.Run(name, func(t *testing.T) {
			r, e := completionFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			dir, err := os.Open(filepath.Join(r.data.Name(), "service-upgrade-stage"))
			journalOK(t, err)
			defer dir.Close()
			stage, err := pinTerminalStage(r.data, dir)
			journalOK(t, err)
			state := filepath.Join(r.data.Name(), "service-agent")
			markerPath := filepath.Join(state, upgradeReportMarkerName)
			ackPath := filepath.Join(state, nodeHealthAckName)
			pending := bytes.Clone(r.marker.raw)
			pair, ok := upgradegrant.ParsePending(pending)
			if !ok {
				t.Fatal("invalid fixture pending marker")
			}
			ack := upgradegrant.HeartbeatAck{Version: 1, Node: e.proof.NodeID, Invocation: strings.Repeat("a", 32), Sequence: 17, Generation: e.generation, Pending: pair}
			raw := upgradeJSON(t, ack)
			put := func(path string, body []byte) {
				t.Helper()
				journalOK(t, exclusive(path, body, 0400))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			put(ackPath, raw)
			var st unix.Stat_t
			journalOK(t, unix.Lstat(ackPath, &st))
			p := upgradegrant.Publication{Ack: ack, Device: uint64(st.Dev), Inode: st.Ino, ChangedSec: int64(st.Ctim.Sec), ChangedNsec: int64(st.Ctim.Nsec), Size: st.Size}
			check := func(step context.Context) error { return r.verify(step) }
			terminal, err := r.complete(ctx, e, p, check, (*os.File).Sync)
			journalOK(t, err)
			want, original := terminal, p
			residue := filepath.Join(dir.Name(), "unrelated")
			switch name {
			case "stage_residue":
				journalOK(t, exclusive(residue, []byte("retain"), 0600))
			case "publication":
				p.Inode++
			case "receipt":
				terminal.Receipt = hash(nil)
			case "missing_ack":
				journalOK(t, os.Remove(ackPath))
			case "ack_temp":
				put(ackPath+".tmp", raw)
			case "lost_authority":
				check = func(context.Context) error { return ErrRecoveryRequired }
			}
			replace := func(path string, body []byte) {
				t.Helper()
				put(path+".new", body)
				journalOK(t, os.Rename(path+".new", path))
			}
			syncs := 0
			syncFile := func(f *os.File) error {
				syncs++
				info, err := f.Stat()
				journalOK(t, err)
				if syncs == 1 {
					if !info.Mode().IsRegular() {
						t.Fatal("first sync did not cover staged marker")
					}
				} else {
					path := dir.Name()
					if syncs == 3 || syncs == 5 {
						path = state
					}
					expected, err := os.Stat(path)
					journalOK(t, err)
					if syncs > 7 || !os.SameFile(info, expected) {
						t.Fatal("wrong sync order", syncs)
					}
				}
				journalOK(t, f.Sync())
				if syncs == failAt[name] {
					return ErrRecoveryRequired
				}
				switch {
				case name == "pending_exchange" && syncs == 2:
					replace(markerPath, pending)
				case name == "ack_exchange" && syncs == 4:
					replace(ackPath, raw)
				case name == "terminal_exchange" && syncs == 6:
					replace(markerPath, upgradeJSON(t, want))
				case name == "late_cancel" && syncs == 7:
					cancel()
				}
				return nil
			}
			err = r.publishTerminal(ctx, stage, p, terminal, check, syncFile)
			if name == "stable" {
				journalOK(t, err)
				marker, err := openUpgradeReportMarker(r.data)
				journalOK(t, err)
				defer marker.close()
				report, ok := upgradegrant.ParseTerminal(marker.raw)
				if !ok || report != want || !upgradeAgentRecordAbsent(marker.state, nodeHealthAckName) {
					t.Fatal("unexpected terminal state")
				}
				entries, err := os.ReadDir(dir.Name())
				journalOK(t, err)
				if len(entries) != 0 {
					t.Fatal("staging directory not empty")
				}
				review, err := parseUpgradeReport(marker.raw)
				journalOK(t, err)
				snapshot, err := scanUpgradeJournal(r.data, &review)
				journalOK(t, err)
				if !review.matchesReceipt(snapshot.records[r.attempt]["receipt.json"]) {
					t.Fatal("published marker does not bind durable receipt")
				}
			} else if err != ErrRecoveryRequired {
				t.Fatal("uncertain publication accepted", err)
			}
			count := failAt[name]
			if count >= 3 && count <= 6 {
				review, err := parseUpgradeReport(upgradeJSON(t, want))
				journalOK(t, err)
				if _, err := scanUpgradeJournal(r.data, &review); err != ErrRecoveryRequired {
					t.Fatal("accepted journal with displaced records")
				}
			}
			switch name {
			case "stable", "late_cancel":
				count = 7
			case "pending_exchange":
				count = 2
			case "ack_exchange":
				count = 4
			case "terminal_exchange":
				count = 6
			case "stage_residue":
				data, err := os.ReadFile(residue)
				journalOK(t, err)
				if string(data) != "retain" {
					t.Fatal("lost unrelated file")
				}
			}
			if syncs != count {
				t.Fatal("wrong publication prefix", syncs, count)
			}
			if r.publishTerminal(t.Context(), stage, original, want, func(context.Context) error { return nil }, syncFile) != ErrRecoveryRequired || syncs != count {
				t.Fatal("publication retried")
			}
		})
	}
}
