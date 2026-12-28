package serviceinstall

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestRecordRollbackFailure(t *testing.T) {
	for _, fault := range []string{
		"swap", "candidate", "marker", "ack", "journal", "prior_plan", "intent_time", "unverified_generation",
		"altered_form", "lost_before", "lost_after", "receipt_sync", "receipt_dir", "late_marker", "late_cancel", "receipt_exchange",
	} {
		t.Run(fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			n := 8
			if fault == "swap" {
				n = 6
			}
			c := newLockedCatalogFixture(t, "initial")
			data := c.j.data
			prior, tail := interruptedUpgradeFixture(t, c.f, n)
			pins, err := c.s.initialPins(ctx, upgradeSnapshot{
				InstallIntentSHA256:  hash(installIntentBytes(tail.Proof.Installed)),
				InstallReceiptSHA256: c.f.b.FromReceiptSHA256,
			})
			journalOK(t, err)
			var plan upgradeJournalPlan
			if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) {
				t.Fatal("invalid fixture plan")
			}
			dir := filepath.Join(data.Name(), "service-upgrade", tail.Directory)
			journalOK(t, os.MkdirAll(dir, 0700))
			for name, body := range tail.Records {
				journalOK(t, exclusive(filepath.Join(dir, name), []byte(body), 0600))
			}
			stagePath := filepath.Join(data.Name(), terminalStageName)
			journalOK(t, os.Mkdir(stagePath, 0700))
			stageDir, err := os.Open(stagePath)
			journalOK(t, err)
			defer stageDir.Close()
			stage, err := pinTerminalStage(data, stageDir)
			journalOK(t, err)
			held, err := scanUpgradeRecords(data)
			journalOK(t, err)
			held, err = recordRollbackIntent(ctx, stage, held, tail.Proof, plan, func(context.Context) error { return nil }, (*os.File).Sync)
			journalOK(t, err)
			tail.Records = maps.Clone(held.records[tail.Directory])
			journalOK(t, checkUpgradeRollbackIntent(prior, tail))
			swapped, err := firstReportForms(t, "stable", tail.Proof, c.f.initial).scan(ctx)
			journalOK(t, err)
			original := swapped.files[0]
			files := pinnedUpgradeFormFixture(t, original, original)
			files.forwarding = tail.Proof.Installed.Forwarding != nil
			forms, err := files.scan(ctx)
			journalOK(t, err)
			path := filepath.Join(t.TempDir(), "node-agent")
			journalOK(t, exclusive(path, []byte("new"), 0555))
			var st unix.Stat_t
			journalOK(t, unix.Stat(path, &st))
			e := upgradeCompletionEvidence{proof: tail.Proof, pins: pins, initial: c.f.initial, target: interruptedStamp(st), forms: forms}
			for i := 0; i <= n; i++ {
				e.times = append(e.times, tail.Proof.IntentTime.Add(time.Duration(i)*time.Second))
			}
			e.observed = e.times[n]
			r := &restoredSwap{journal: held, forms: forms, intentAt: e.times[n]}
			marker := func() { journalOK(t, exclusive(c.j.pending, []byte("retain"), 0600)) }
			switch fault {
			case "marker":
				marker()
			case "ack":
				journalOK(t, exclusive(filepath.Join(filepath.Dir(c.j.pending), nodeHealthAckName), []byte("retain"), 0600))
			case "journal":
				file := filepath.Join(dir, "rollback_intent.json")
				journalOK(t, exclusive(file+".new", []byte(tail.Records["rollback_intent.json"]), 0600))
				journalOK(t, os.Rename(file+".new", file))
			case "prior_plan":
				e.pins.plan = hash(nil)
			case "intent_time":
				r.intentAt = r.intentAt.Add(time.Millisecond)
			case "unverified_generation":
				e.generation = hash([]byte("unverified"))
			case "altered_form":
				e.forms.files[1][unitPath(helperUnitName)] = swapped.files[1][unitPath(helperUnitName)]
			}
			syncs := 0
			check := func(context.Context) error {
				if fault == "lost_before" || fault == "lost_after" && syncs == 2 {
					return ErrRecoveryRequired
				}
				return nil
			}
			syncFile := func(f *os.File) error {
				syncs++
				if syncs > 2 || filepath.Base(f.Name()) != []string{"receipt.json", tail.Directory}[syncs-1] {
					t.Fatal("unexpected sync", f.Name(), syncs)
				}
				journalOK(t, f.Sync())
				if syncs == 1 && fault == "receipt_sync" || syncs == 2 && fault == "receipt_dir" {
					return ErrRecoveryRequired
				}
				if syncs == 2 {
					switch fault {
					case "late_marker":
						marker()
					case "late_cancel":
						cancel()
					case "receipt_exchange":
						file := filepath.Join(dir, "receipt.json")
						raw, err := os.ReadFile(file)
						journalOK(t, err)
						journalOK(t, exclusive(file+".new", raw, 0600))
						journalOK(t, os.Rename(file+".new", file))
					}
				}
				return nil
			}
			err = r.recordFailure(ctx, stage, e, check, syncFile)
			want := map[string]int{"swap": 2, "candidate": 2, "lost_after": 2, "receipt_sync": 1, "receipt_dir": 2, "late_marker": 2, "late_cancel": 2, "receipt_exchange": 2}[fault]
			if syncs != want {
				t.Fatal("unexpected durable prefix", syncs, want, err)
			}
			if fault == "swap" || fault == "candidate" {
				journalOK(t, err)
			} else if err != ErrRecoveryRequired {
				t.Fatal("accepted uncertain rollback failure", err)
			}
			if r.recordFailure(t.Context(), stage, e, check, syncFile) != ErrRecoveryRequired || syncs != want {
				t.Fatal("retried failure receipt")
			}
			snapshot, err := scanUpgradeRecords(data)
			journalOK(t, err)
			records := snapshot.records[tail.Directory]
			raw, present := records["receipt.json"]
			delete(records, "receipt.json")
			if !maps.Equal(records, tail.Records) || present != (want > 0) {
				t.Fatal("unexpected journal changes")
			}
			if present {
				var receipt upgradegrant.RollbackFailureReceipt
				var last upgradeJournalStage
				intent := tail.Records["rollback_intent.json"]
				stages := append(upgradegrant.CompletedStages()[:n], "rollback_intent")
				if !canonicalUpgradeRecord(intent, &last) || !canonicalUpgradeRecord(raw, &receipt) || !receipt.Valid() ||
					receipt.Outcome != "rollback_failed" || receipt.Binding != last.Binding || receipt.LastStageSHA256 != hash([]byte(intent)) ||
					!slices.Equal(receipt.Stages, stages) || !slices.Equal(receipt.Evidence.StageTimes, e.times) ||
					receipt.Evidence.ToGenerationSHA256 != "" || receipt.Evidence.FromGenerationSHA256 != plan.Binding.GenerationSHA256 ||
					receipt.Evidence.FromManifestSHA256 != e.initial.ManifestSHA256 || receipt.Evidence.ToManifestSHA256 != plan.Binding.ManifestSHA256 {
					t.Fatal("wrong rollback failure evidence")
				}
				got := receipt.Evidence.Files
				agent := got[len(got)-1]
				if len(got) != len(original)+1 || agent.Inode != st.Ino || agent.SHA256 != plan.Binding.TargetAgentSHA256 {
					t.Fatal("missing staged agent")
				}
				for _, file := range got[:len(got)-1] {
					if file.SHA256 != hash([]byte(original[file.Path].body)) || file.Inode != forms.stamps[1][file.Path].Ino {
						t.Fatal("wrong restored file", file.Path)
					}
				}
			}
			if fault == "marker" || fault == "late_marker" {
				raw, err := os.ReadFile(c.j.pending)
				if err != nil || string(raw) != "retain" {
					t.Fatal("marker lost")
				}
			} else if _, err := os.Stat(c.j.pending); !os.IsNotExist(err) {
				t.Fatal("unexpected marker", err)
			}
		})
	}
}
