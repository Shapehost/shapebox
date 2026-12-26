package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestUpgradeCompletionWrite(t *testing.T) {
	for _, name := range []string{"stable", "publication", "wrong_generation", "backup", "missing_ack", "lost_before", "stage_sync", "stage_dir", "lost_between", "ack_exchange", "receipt_sync", "receipt_dir", "late_cancel", "lost_after", "receipt_exchange"} {
		t.Run(name, func(t *testing.T) {
			r, e := completionFixture(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			pair, ok := upgradegrant.ParsePending(r.marker.raw)
			if !ok {
				t.Fatal("missing pending marker")
			}
			ack := upgradegrant.HeartbeatAck{Version: 1, Node: e.proof.NodeID, Invocation: strings.Repeat("a", 32), Sequence: 17, Generation: e.generation, Pending: pair}
			raw := upgradeJSON(t, ack)
			path := filepath.Join(r.data.Name(), "service-agent", nodeHealthAckName)
			put := func(path string) {
				journalOK(t, exclusive(path, raw, 0400))
				journalOK(t, os.Chown(path, int(UID), int(GID)))
			}
			put(path)
			var st unix.Stat_t
			journalOK(t, unix.Lstat(path, &st))
			p := upgradegrant.Publication{Ack: ack, Device: uint64(st.Dev), Inode: st.Ino, ChangedSec: int64(st.Ctim.Sec), ChangedNsec: int64(st.Ctim.Nsec), Size: st.Size}
			switch name {
			case "publication":
				p.Inode++
			case "wrong_generation":
				e.generation = hash(nil)
			case "backup":
				delete(e.forms.files[0], unitPath(helperUnitName))
			case "missing_ack":
				journalOK(t, os.Remove(path))
			}
			checks, syncs := 0, 0
			check := func(context.Context) error {
				checks++
				if name == "lost_before" && checks == 1 || name == "lost_between" && checks == 2 || name == "lost_after" && checks == 3 {
					return ErrRecoveryRequired
				}
				return nil
			}
			syncFile := func(f *os.File) error {
				syncs++
				if syncs > 4 || f != []*os.File{r.completed, r.dir, r.receipt, r.dir}[syncs-1] {
					t.Fatal("wrong sync order", syncs)
				}
				journalOK(t, f.Sync())
				if name == []string{"stage_sync", "stage_dir", "receipt_sync", "receipt_dir"}[syncs-1] {
					return ErrRecoveryRequired
				}
				if syncs == 2 && name == "ack_exchange" {
					put(path + ".next")
					journalOK(t, os.Rename(path+".next", path))
				}
				if syncs == 4 {
					switch name {
					case "late_cancel":
						cancel()
					case "receipt_exchange":
						file := filepath.Join(r.data.Name(), "service-upgrade", r.attempt, "receipt.json")
						b, err := os.ReadFile(file)
						journalOK(t, err)
						journalOK(t, exclusive(file+".next", b, 0600))
						journalOK(t, os.Rename(file+".next", file))
					}
				}
				return nil
			}
			got, err := r.complete(ctx, e, p, check, syncFile)
			want := map[string]int{"stable": 4, "stage_sync": 1, "stage_dir": 2, "lost_between": 2, "ack_exchange": 2, "receipt_sync": 3, "receipt_dir": 4, "late_cancel": 4, "lost_after": 4, "receipt_exchange": 4}[name]
			if syncs != want {
				t.Fatal("wrong durable prefix", syncs, want, err)
			}
			if name == "stable" {
				if err != nil || !got.Valid() || got.Pending() != pair || got.Receipt != hash([]byte(r.journal.records[r.attempt]["receipt.json"])) || checks != 3 {
					t.Fatal("missing completion", err)
				}
			} else if err != ErrRecoveryRequired || got != (upgradegrant.Terminal{}) {
				t.Fatal("released uncertain receipt", err)
			}
			if _, err := r.complete(t.Context(), e, p, check, syncFile); err != ErrRecoveryRequired || syncs != want {
				t.Fatal("repeated terminal write")
			}
			snapshot, err := scanUpgradeRecords(r.data)
			journalOK(t, err)
			records := snapshot.records[r.attempt]
			if (records["completed.json"] != "") != (want > 0) || (records["receipt.json"] != "") != (want > 2) {
				t.Fatal("removed or added evidence")
			}
			marker, err := openUpgradeReportMarker(r.data)
			journalOK(t, err)
			defer marker.close()
			if string(marker.raw) != string(r.marker.raw) {
				t.Fatal("changed pending marker")
			}
		})
	}
}
