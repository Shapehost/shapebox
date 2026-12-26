package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestWriterStackJournal(t *testing.T) {
	for _, name := range []string{"advance", "rollback_swap", "rollback_helper", "wrong_plan", "unresolved", "replaced", "lost_ownership", "wrong_direction"} {
		t.Run(name, func(t *testing.T) {
			c := newLockedCatalogFixture(t, "initial")
			data := c.j.data
			rollback := name == "rollback_swap" || name == "rollback_helper"
			n := 8
			if name == "rollback_swap" {
				n = 6
			}
			prior, tail := interruptedUpgradeFixture(t, c.f, n)
			if rollback {
				addRollbackIntent(t, tail, upgradeRollbackPredecessor(n))
			}
			var plan upgradeJournalPlan
			if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) {
				t.Fatal("plan")
			}
			dir := filepath.Join(data.Name(), "service-upgrade", tail.Directory)
			journalOK(t, os.MkdirAll(dir, 0700))
			for file, raw := range tail.Records {
				journalOK(t, exclusive(filepath.Join(dir, file), []byte(raw), 0600))
			}
			path := filepath.Join(data.Name(), terminalStageName)
			journalOK(t, os.Mkdir(path, 0700))
			stage, err := os.Open(path)
			journalOK(t, err)
			defer stage.Close()
			pin, err := pinTerminalStage(data, stage)
			journalOK(t, err)
			initial, err := scanUpgradeRecords(data)
			journalOK(t, err)
			in := upgradeCompletionInput{stage: pin, settled: prior, reviewed: tail.Reviewed}
			switch name {
			case "wrong_plan":
				in.reviewed = hash([]byte("other"))
			case "unresolved":
				in.settled.PendingResolved = false
			case "wrong_direction":
				rollback = true
			case "replaced":
				file := filepath.Join(dir, "helper_started.json")
				journalOK(t, exclusive(file+".new", []byte(tail.Records["helper_started.json"]), 0600))
				journalOK(t, os.Rename(file+".new", file))
			}
			checks := 0
			protect := func(context.Context) error {
				checks++
				if name == "lost_ownership" && checks == 2 {
					return ErrRecoveryRequired
				}
				return nil
			}
			inspect := func(step context.Context, snapshot *upgradeJournalSnapshot) error {
				got, err := in.stackTail(step, tail.Proof, plan, snapshot, rollback, protect)
				if err != nil {
					return err
				}
				if got.Reviewed != tail.Reviewed || got.Directory != tail.Directory || got.Pending != upgradeMarkerAbsent || got.Reopen != upgradeMarkerAbsent || !got.Exhaustive {
					t.Fatal("lost reviewed pins")
				}
				if rollback {
					return checkUpgradeRollbackIntent(prior, got)
				}
				if d, e := classifyUpgradeInterruption(prior, got); e != nil || d != upgradeInspectBackups {
					return ErrRecoveryRequired
				}
				if len(got.Records) != 8+checks/2 {
					t.Fatal("wrong append phase", len(got.Records), checks)
				}
				delete(got.Records, "plan.json")
				return nil
			}
			if name == "advance" {
				after, marker, err := appendCheckedJournal(t.Context(), pin, initial, tail.Proof, plan, 8, false, inspect, (*os.File).Sync, nil)
				if err != nil || marker != nil || after == nil || checks != 4 || len(after.records[tail.Directory]) != 10 {
					t.Fatal("append", err, checks)
				}
				if _, err := in.stackTail(t.Context(), tail.Proof, plan, initial, false, protect); err == nil {
					t.Fatal("stale journal accepted")
				}
				return
			}
			err = inspect(t.Context(), initial)
			if name == "rollback_swap" || name == "rollback_helper" {
				if err != nil || checks != 2 {
					t.Fatal("rollback", err, checks)
				}
			} else if err == nil || name == "lost_ownership" && checks != 2 {
				t.Fatal("missed refusal", err, checks)
			}
		})
	}
}
