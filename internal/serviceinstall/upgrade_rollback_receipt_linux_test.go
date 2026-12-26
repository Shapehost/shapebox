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

func prepareRestoredReceipt(t *testing.T, r *restoredSwap, in *upgradeCompletionInput, proof upgradeHistoricalProof, n int) {
	t.Helper()
	ctx := t.Context()
	swapped, err := firstReportForms(t, "stable", proof, in.initial).scan(ctx)
	journalOK(t, err)
	original := swapped.files[0]
	files := pinnedUpgradeFormFixture(t, original, original)
	files.forwarding = proof.Installed.Forwarding != nil
	forms, err := files.scan(ctx)
	journalOK(t, err)
	r.forms = forms
	in.backups = files.backups
	path := filepath.Join(t.TempDir(), "node-agent")
	journalOK(t, exclusive(path, []byte("new"), 0555))
	var st unix.Stat_t
	journalOK(t, unix.Stat(path, &st))
	in.target = interruptedStamp(st)
	for range n {
		in.prior = append(in.prior, proof.IntentTime)
	}
}

// Continue from the same writer that checked the restored helper, node and
// heartbeats. No journal read can manufacture the successful health review.
func testRestoredReceipt(t *testing.T, fault string, r *restoredSwap, in upgradeCompletionInput, proof upgradeHistoricalProof, plan upgradeJournalPlan, dir string, live runningReportReview, retained rollbackWitnessEvidence, reopen func(context.Context) (rollbackWitnessEvidence, error)) rollbackWitnessEvidence {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	n := 8
	if fault == "swap" {
		n = 6
	}
	name := filepath.Base(dir)
	prefix := maps.Clone(r.journal.records[name])
	if r.verified == nil || len(prefix) != n+2 {
		t.Fatal("missing verified rollback prefix")
	}
	forms := r.forms
	original := forms.files[0]
	times := append(slices.Clone(in.prior), r.intentAt)
	expected := upgradeCompletionEvidence{proof: proof, pins: in.pins, initial: in.initial, target: in.target, forms: forms, times: times, generation: retained.generation, observed: proof.IntentTime.Add(time.Minute)}
	receiptBytes, receiptErr := expected.interruptedReceipt(prefix, true, proof.Generation.CgroupInode+1)
	journalOK(t, receiptErr)
	retained.receipt = string(receiptBytes)
	if r.verified.evidence != retained {
		t.Fatal("restart did not retain the exact verified observation")
	}
	state := filepath.Join(in.stage.data.Name(), "service-agent")
	marker := func(file string) {
		journalOK(t, exclusive(filepath.Join(state, file), []byte("retain"), 0600))
	}
	exchange := func(base string) {
		file := filepath.Join(dir, base)
		raw, err := os.ReadFile(file)
		journalOK(t, err)
		journalOK(t, exclusive(file+".new", raw, 0600))
		journalOK(t, os.Rename(file+".new", file))
	}
	switch fault {
	case "inode":
		r.verified.units.cgroupInode++
	case "generation":
		r.verified.generation = proof.Generation.SHA256()
	case "target":
		in.target.Ino++
	case "verified_at":
		r.verified.verifiedAt = r.verified.verifiedAt.Add(time.Second)
	case "missing_health":
		r.verified = nil
	case "marker":
		marker(upgradeReportMarkerName)
	case "ack":
		marker(nodeHealthAckName)
	case "journal":
		exchange("rollback_intent.json")
	case "prior_plan":
		in.pins.plan = hash(nil)
	case "intent_time":
		r.intentAt = proof.IntentTime.Add(-time.Millisecond)
	case "altered_form":
		key := unitPath(helperUnitName)
		changed := r.forms.files[1][key]
		changed.body += " "
		r.forms.files[1][key] = changed
	case "process_drift":
		observe := live.observe
		live.observe = func(step context.Context, p Plan, digest string) (runningUpgradeUnits, error) {
			units, err := observe(step, p, digest)
			units.nodeProcess.start++
			return units, err
		}
	}
	syncs := 0
	before, after := false, false
	observe := func(step context.Context) (rollbackWitnessEvidence, error) {
		got := retained
		if fault == "swap" || fault == "candidate" {
			if reopen == nil {
				t.Fatal("missing cold observer")
			}
			var err error
			got, err = reopen(step)
			journalOK(t, err)
		}
		if syncs == 0 {
			before = true
		}
		if syncs == 2 {
			after = true
		}
		switch fault {
		case "observer_error":
			return got, ErrRecoveryRequired
		case "observer_historical":
			got.historical += " "
		case "observer_receipt":
			got.receipt += " "
		case "observer_journal":
			got.journal += " "
		case "observer_dispatch":
			got.dispatch++
		case "observer_window":
			got.window.until++
		case "observer_baseline":
			got.baseline.digest = hash(nil)
		case "observer_generation":
			got.generation = proof.Generation.SHA256()
		case "observer_late":
			if syncs == 2 {
				got.window.until++
			}
		}
		return got, nil
	}
	if fault == "observer_missing" {
		observe = nil
	}
	check := func(context.Context) error {
		if fault == "lost_before" || fault == "lost_after" && syncs == 2 {
			return ErrRecoveryRequired
		}
		return nil
	}
	syncFile := func(f *os.File) error {
		syncs++
		if syncs > 2 || filepath.Base(f.Name()) != []string{"receipt.json", name}[syncs-1] {
			t.Fatal("unexpected sync", f.Name(), syncs)
		}
		journalOK(t, f.Sync())
		if syncs == 1 && fault == "receipt_sync" || syncs == 2 && fault == "receipt_dir" {
			return ErrRecoveryRequired
		}
		if syncs == 2 {
			switch fault {
			case "late_marker":
				marker(upgradeReportMarkerName)
			case "late_cancel":
				cancel()
			case "receipt_exchange":
				exchange("receipt.json")
			}
		}
		return nil
	}
	err := r.recordRolledBack(ctx, in, proof, plan, live, observe, check, syncFile)
	if (fault == "swap" || fault == "candidate" || fault == "observer_late") && (!before || !after) {
		t.Fatal("missing independent evidence comparison around publication")
	}
	want := map[string]int{"observer_late": 2, "swap": 2, "candidate": 2, "lost_after": 2, "receipt_sync": 1, "receipt_dir": 2, "late_marker": 2, "late_cancel": 2, "receipt_exchange": 2}[fault]
	if syncs != want || !r.consumed {
		t.Fatal("unexpected rollback publication", syncs, want, err)
	}
	if fault == "swap" || fault == "candidate" {
		journalOK(t, err)
	} else if err != ErrRecoveryRequired {
		t.Fatal("accepted uncertain rollback", err)
	}
	retry, stop := context.WithTimeout(t.Context(), time.Minute)
	defer stop()
	e := upgradeCompletionEvidence{proof: proof, pins: in.pins, initial: in.initial, target: in.target, forms: forms, times: times, observed: times[n]}
	if r.recordRolledBack(retry, in, proof, plan, live, observe, check, syncFile) != ErrRecoveryRequired ||
		r.recordFailure(retry, in.stage, e, check, syncFile) != ErrRecoveryRequired || syncs != want {
		t.Fatal("retried terminal publication")
	}
	snapshot, err := scanUpgradeRecords(in.stage.data)
	journalOK(t, err)
	records := snapshot.records[name]
	raw, present := records["receipt.json"]
	delete(records, "receipt.json")
	if !maps.Equal(records, prefix) || present != (want > 0) {
		t.Fatal("unexpected journal changes")
	}
	if present {
		if raw != retained.receipt {
			t.Fatal("published receipt differs from retained evidence")
		}
		var receipt upgradegrant.RollbackReceipt
		var last upgradeJournalStage
		intent := prefix["rollback_intent.json"]
		stages := append(upgradegrant.CompletedStages()[:n], "rollback_intent")
		restored := proof.Generation
		restored.CgroupInode++
		if !canonicalUpgradeRecord(intent, &last) || !canonicalUpgradeRecord(raw, &receipt) || !receipt.Valid() ||
			receipt.Outcome != "rolled_back" || receipt.Binding != last.Binding || receipt.LastStageSHA256 != hash([]byte(intent)) ||
			!slices.Equal(receipt.Stages, stages) || !slices.Equal(receipt.Evidence.StageTimes, times) ||
			receipt.VerifiedAt.Before(times[n]) || receipt.RestoredCgroupInode != restored.CgroupInode ||
			receipt.Evidence.ToGenerationSHA256 != restored.SHA256() || receipt.Evidence.FromGenerationSHA256 != plan.Binding.GenerationSHA256 ||
			receipt.Evidence.FromManifestSHA256 != in.initial.ManifestSHA256 || receipt.Evidence.ToManifestSHA256 != plan.Binding.ManifestSHA256 {
			t.Fatal("wrong rollback evidence")
		}
		got := receipt.Evidence.Files
		agent := got[len(got)-1]
		if len(got) != len(original)+1 || agent.Device != in.target.Dev || agent.Inode != in.target.Ino || agent.SHA256 != plan.Binding.TargetAgentSHA256 {
			t.Fatal("missing staged agent")
		}
		for _, file := range got[:len(got)-1] {
			stamp := forms.stamps[1][file.Path]
			if file.SHA256 != hash([]byte(original[file.Path].body)) || file.Device != stamp.Dev || file.Inode != stamp.Ino {
				t.Fatal("wrong restored file", file.Path)
			}
		}
	}
	for _, base := range []string{upgradeReportMarkerName, nodeHealthAckName} {
		raw, err := os.ReadFile(filepath.Join(state, base))
		if base == upgradeReportMarkerName && (fault == "marker" || fault == "late_marker") || base == nodeHealthAckName && fault == "ack" {
			if err != nil || string(raw) != "retain" {
				t.Fatal("agent evidence lost", base)
			}
		} else if !os.IsNotExist(err) {
			t.Fatal("unexpected agent evidence", base, err)
		}
	}
	return retained
}
