package serviceinstall

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPublishUpgradePlan(t *testing.T) {
	for _, name := range []string{
		"initial", "prior", "invalid", "stale", "collision", "symlink", "pending", "canceled", "authority", "root_refused",
		"plan_sync", "attempt_sync", "journal_sync", "data_sync", "plan_replaced", "prior_replaced", "late_marker", "late_cancel", "late_authority", "lost_lock",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			fixture := "initial"
			if name == "prior" || name == "prior_replaced" {
				fixture = "after rollback"
			}
			c := newLockedCatalogFixture(t, fixture)
			data := c.j.data
			journal := filepath.Join(data.Name(), "service-upgrade")
			journalOK(t, os.Mkdir(filepath.Join(data.Name(), terminalStageName), 0700))
			before, err := scanUpgradeJournal(data, nil)
			journalOK(t, err)
			unchanged, err := scanUpgradeJournal(data, nil)
			journalOK(t, err)
			reviewed := upgradeRecords(t, c.f, upgradeReplayFixture().Attempts[1])["plan.json"]
			if name == "invalid" {
				reviewed += "\n"
			}
			attempt := fmt.Sprintf("%04d-%s", len(before.attempts)+1, hash([]byte(reviewed)))
			dir := filepath.Join(journal, attempt)
			plan := filepath.Join(dir, "plan.json")
			replace := func(path string) {
				t.Helper()
				raw, err := os.ReadFile(path)
				journalOK(t, err)
				journalOK(t, exclusive(path+".new", raw, 0600))
				journalOK(t, os.Rename(path+".new", path))
			}
			switch name {
			case "canceled":
				cancel()
			case "stale":
				replace(filepath.Join(data.Name(), "service-install", "complete.json"))
			case "pending":
				journalOK(t, exclusive(c.j.pending, []byte("hold"), 0600))
			case "symlink":
				journalOK(t, os.Symlink(t.TempDir(), journal))
			}
			roots, syncs, checks := 0, 0, 0
			afterRoot := func(created bool) bool {
				t.Helper()
				roots++
				if roots != 1 || created != (fixture == "initial") || syncs != 0 {
					t.Fatal("unexpected journal transition", roots, created, syncs)
				}
				if name == "collision" {
					journalOK(t, os.Mkdir(dir, 0700))
					journalOK(t, exclusive(plan, []byte("retain"), 0600))
				}
				return name != "root_refused"
			}
			check := func(context.Context) error {
				checks++
				if name == "authority" || name == "late_authority" && syncs == 4 {
					return ErrRecoveryRequired
				}
				return nil
			}
			syncFile := func(f *os.File) error {
				t.Helper()
				if roots != 1 || checks == 0 || syncs >= 4 {
					t.Fatal("premature or repeated sync", roots, checks, syncs)
				}
				held, err := f.Stat()
				journalOK(t, err)
				named, err := os.Lstat([]string{plan, dir, journal, data.Name()}[syncs])
				journalOK(t, err)
				if !os.SameFile(held, named) {
					t.Fatal("unexpected sync descriptor", syncs)
				}
				syncs++
				if name == []string{"plan_sync", "attempt_sync", "journal_sync", "data_sync"}[syncs-1] {
					return unix.EIO
				}
				journalOK(t, f.Sync())
				if syncs == 4 {
					switch name {
					case "plan_replaced":
						replace(plan)
					case "prior_replaced":
						replace(filepath.Join(journal, before.attempts[0], "receipt.json"))
					case "late_marker":
						journalOK(t, exclusive(c.j.pending, []byte("hold"), 0600))
					case "late_cancel":
						cancel()
					case "lost_lock":
						journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
					}
				}
				return nil
			}
			got, err := publishUpgradePlan(ctx, data, before, reviewed, afterRoot, check, syncFile)
			if !reflect.DeepEqual(before, unchanged) {
				t.Fatal("modified authenticated snapshot")
			}
			if name == "initial" || name == "prior" {
				journalOK(t, err)
				current, err := scanUpgradeRecords(data)
				journalOK(t, err)
				if !reflect.DeepEqual(got, current) || len(current.attempts) != len(before.attempts)+1 ||
					len(current.records[attempt]) != 1 || current.records[attempt]["plan.json"] != reviewed ||
					current.remaining != before.remaining-int64(len(reviewed)) {
					t.Fatal("unexpected plan publication")
				}
			} else if err != ErrRecoveryRequired || got != nil {
				t.Fatal("unsafe publication result", err)
			}
			want := 4
			switch name {
			case "invalid", "stale", "collision", "symlink", "pending", "canceled", "authority", "root_refused":
				want = 0
			case "plan_sync":
				want = 1
			case "attempt_sync":
				want = 2
			case "journal_sync":
				want = 3
			}
			if syncs != want {
				t.Fatal("wrong sync count", syncs, want)
			}
			if want > 0 || name == "collision" {
				raw, err := os.ReadFile(plan)
				journalOK(t, err)
				if name == "collision" {
					reviewed = "retain"
				}
				if string(raw) != reviewed {
					t.Fatal("lost or overwritten plan")
				}
			} else if _, err := os.Lstat(plan); !os.IsNotExist(err) {
				t.Fatal("unexpected plan record", err)
			}
			if _, err := os.Lstat(filepath.Join(dir, "intent.json")); !os.IsNotExist(err) {
				t.Fatal("published intent before backups")
			}
		})
	}
}

// Exercise the actual descriptor and journal handoffs without systemd.
func TestUpgradePublicationChain(t *testing.T) {
	for _, fixture := range []string{"initial", "after rollback"} {
		t.Run(fixture, func(t *testing.T) {
			c := newLockedCatalogFixture(t, fixture)
			data := c.j.data
			ctx := t.Context()
			stagePath := filepath.Join(data.Name(), terminalStageName)
			journalOK(t, os.Mkdir(stagePath, 0700))
			dir, e := os.Open(stagePath)
			journalOK(t, e)
			defer dir.Close()
			before, e := scanUpgradeJournal(data, nil)
			journalOK(t, e)
			proof := upgradeHistoricalProof{c.f.e, c.f.now}
			records := upgradeRecords(t, c.f, upgradeReplayFixture().Attempts[1])
			var plan upgradeJournalPlan
			if !canonicalUpgradeRecord(records["plan.json"], &plan) {
				t.Fatal("plan")
			}
			p := proof.Installed
			const path = configRoot + "/preflight.json"
			raw, e := DeriveTeardownFile(p, path, []byte(c.f.initial.HelperPreflight))
			journalOK(t, e)
			originals := map[string]upgradeBackupFile{
				unitPath(helperUnitName): {body: p.HelperUnit, mode: 0644},
				unitPath(nodeUnitName):   {body: p.NodeUnit, mode: 0644},
				path:                     {body: string(raw), mode: 0600},
			}
			if p.Forwarding != nil {
				originals[unitPath(networkUnitName)] = upgradeBackupFile{body: p.Forwarding.Unit, mode: 0644}
			}
			files := pinnedUpgradeFormFixture(t, nil, originals)
			files.forwarding = p.Forwarding != nil
			check := func(step context.Context) error { return step.Err() }
			planned, e := publishUpgradePlan(ctx, data, before, records["plan.json"], func(first bool) bool { return first == (fixture == "initial") }, check, (*os.File).Sync)
			journalOK(t, e)
			stage, e := pinTerminalStage(data, dir)
			journalOK(t, e)
			forms, e := publishUpgradeBackups(ctx, *files, proof, c.f.initial, check, (*os.File).Sync)
			journalOK(t, e)
			stable := func(step context.Context) error { _, _, e := files.confirm(step, forms); return e }
			committed, e := recordUpgradeIntent(ctx, stage, planned, proof, plan, stable, (*os.File).Sync)
			journalOK(t, e)
			current, e := liveAdmissionPrefix(data, before, proof, plan, 1)
			journalOK(t, e)
			if !reflect.DeepEqual(current, committed) {
				t.Fatal("intent differs from staging input")
			}
			if again, e := recordUpgradeIntent(ctx, stage, planned, proof, plan, stable, (*os.File).Sync); e != ErrRecoveryRequired || again != nil {
				t.Fatal("replayed intent")
			}
		})
	}
}
