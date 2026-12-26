package serviceinstall

import (
	"bytes"
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func TestRecordUnverified(t *testing.T) {
	for _, name := range []string{
		"dispatch", "health", "verified", "prior_plan", "intent", "future", "short_times",
		"generation", "target_size", "unit", "backup", "lost_before", "lost_after",
		"receipt_sync", "receipt_dir", "late_cancel", "receipt_exchange",
	} {
		t.Run(name, func(t *testing.T) {
			n := 11
			switch name {
			case "dispatch":
				n = 10
			case "verified":
				n = 13
			}
			r, e := completionFixtureAt(t, n)
			before := maps.Clone(r.journal.records[r.attempt])
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "prior_plan":
				e.pins.plan = hash(nil)
			case "intent":
				e.times[0] = e.times[0].Add(time.Millisecond)
			case "future":
				e.observed = e.observed.Add(-time.Nanosecond)
			case "short_times":
				e.times = e.times[:n-1]
			case "generation":
				e.generation = e.proof.Generation.SHA256()
			case "target_size":
				e.target.Size++
			case "unit":
				path := unitPath(nodeUnitName)
				f := e.forms.files[1][path]
				f.body += "# altered"
				e.forms.files[1][path] = f
			case "backup":
				delete(e.forms.files[0], unitPath(helperUnitName))
			}
			syncs := 0
			var checkedBefore, checkedAfter bool
			check := func(context.Context) error {
				if syncs == 0 {
					checkedBefore = true
					if name == "lost_before" {
						return ErrRecoveryRequired
					}
				}
				if syncs == 2 {
					checkedAfter = true
					if name == "lost_after" {
						return ErrRecoveryRequired
					}
				}
				return nil
			}
			syncFile := func(f *os.File) error {
				syncs++
				if !checkedBefore || syncs > 2 || f != []*os.File{r.receipt, r.dir}[syncs-1] {
					t.Fatal("unexpected sync", syncs)
				}
				journalOK(t, f.Sync())
				if syncs == 1 && name == "receipt_sync" || syncs == 2 && name == "receipt_dir" {
					return ErrRecoveryRequired
				}
				if syncs == 2 {
					switch name {
					case "late_cancel":
						cancel()
					case "receipt_exchange":
						path := filepath.Join(r.data.Name(), "service-upgrade", r.attempt, "receipt.json")
						raw, err := os.ReadFile(path)
						journalOK(t, err)
						journalOK(t, exclusive(path+".new", raw, 0600))
						journalOK(t, os.Rename(path+".new", path))
					}
				}
				return nil
			}
			err := r.recordUnverified(ctx, e, check, syncFile)
			want := map[string]int{"dispatch": 2, "health": 2, "lost_after": 2, "receipt_sync": 1, "receipt_dir": 2, "late_cancel": 2, "receipt_exchange": 2}[name]
			if syncs != want {
				t.Fatal("wrong durable prefix", syncs, want, err)
			}
			if name == "dispatch" || name == "health" {
				if err != nil || !checkedAfter {
					t.Fatal("missing durable failure receipt", err)
				}
			} else if err != ErrRecoveryRequired {
				t.Fatal("accepted uncertain receipt", err)
			}
			if want > 0 {
				if r.recordUnverified(t.Context(), e, check, syncFile) != ErrRecoveryRequired ||
					r.record(t.Context(), syncFile) != ErrRecoveryRequired ||
					r.recordVerified(t.Context(), syncFile) != ErrRecoveryRequired || syncs != want {
					t.Fatal("continued after terminal write")
				}
			}
			snapshot, err := scanUpgradeRecords(r.data)
			journalOK(t, err)
			records := snapshot.records[r.attempt]
			raw, present := records["receipt.json"]
			delete(records, "receipt.json")
			if !maps.Equal(records, before) || present != (want > 0) {
				t.Fatal("unexpected journal changes")
			}
			if present {
				var got upgradegrant.UnverifiedReceipt
				stages := upgradegrant.CompletedStages()[:n]
				var last upgradeJournalStage
				tail := before[stages[n-1]+".json"]
				if !canonicalUpgradeRecord(tail, &last) || !canonicalUpgradeRecord(raw, &got) || !got.Valid() ||
					got.Outcome != "node_unverified" || got.Binding != last.Binding || got.LastStageSHA256 != hash([]byte(tail)) ||
					!slices.Equal(got.Stages, stages) || !slices.Equal(got.Evidence.StageTimes, e.times) ||
					got.Evidence.ToGenerationSHA256 != e.generation || got.Evidence.FromManifestSHA256 != e.initial.ManifestSHA256 ||
					got.Evidence.Files[len(got.Evidence.Files)-1].Inode != e.target.Ino {
					t.Fatal("wrong failure evidence")
				}
			}
			marker, err := openUpgradeReportMarker(r.data)
			journalOK(t, err)
			defer marker.close()
			if marker.fileStamp != r.marker.fileStamp || !bytes.Equal(marker.raw, r.marker.raw) {
				t.Fatal("changed pending marker")
			}
		})
	}
}
