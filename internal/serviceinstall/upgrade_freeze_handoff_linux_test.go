package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Drive the real journal and freeze intent through the last admission
// check and the first append. No service or kernel freezer is touched.
func TestFreezeHandoff(t *testing.T) {
	for _, name := range []string{
		"stable", "drain", "checkpoint", "thaw", "cancel_drain", "expire_revalidation",
		"stale_prefix", "stage_residue", "record_sync", "directory_sync", "expire_sync",
		"intent_replaced", "cancel_sync", "lost_lock",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c := newLockedCatalogFixture(t, "initial")
			data := c.j.data
			_, tail := interruptedUpgradeFixture(t, c.f, 4)
			reviewed := tail.Records["plan.json"]
			var plan upgradeJournalPlan
			if !canonicalUpgradeRecord(reviewed, &plan) {
				t.Fatal("invalid fixture plan")
			}
			helper := upgradeHelperProcess{8501, 10, c.f.e.Generation.HelperSHA256, upgradeJournalStamp{Dev: 1, Ino: 100, Size: 3}}
			now := c.f.now
			clock := func() time.Time { return now }
			stagePath := filepath.Join(data.Name(), terminalStageName)
			journalOK(t, os.Mkdir(stagePath, 0700))
			stageDir, err := os.Open(stagePath)
			journalOK(t, err)
			defer stageDir.Close()
			base, err := os.MkdirTemp("/run", "sb-handoff-")
			journalOK(t, err)
			defer os.RemoveAll(base)
			dir, err := os.Open(base)
			journalOK(t, err)
			defer dir.Close()
			attempt := filepath.Join(data.Name(), "service-upgrade", tail.Directory)
			record := filepath.Join(attempt, "helper_quiescent.json")
			replace := func(path string) {
				t.Helper()
				raw, err := os.ReadFile(path)
				journalOK(t, err)
				journalOK(t, exclusive(path+".new", raw, 0600))
				journalOK(t, os.Rename(path+".new", path))
			}
			authenticated, err := scanUpgradeJournal(data, nil)
			journalOK(t, err)
			publish := func(context.Context) error {
				writeInterruptedPrefix(t, c, "admission_closed")
				return nil
			}
			var thawed, drained, revalidated bool
			ok := func(context.Context) error { return nil }
			w := upgradeFreezeWindow{
				check: ok, freeze: ok, inventory: ok, owner: ok,
				thaw: func(context.Context) error {
					if name == "thaw" {
						return unix.EIO
					}
					thawed = true
					return nil
				},
				drained: func(context.Context) error {
					if !thawed {
						t.Fatal("drain before thaw")
					}
					switch name {
					case "drain":
						return ErrUpgradeRuntimeNotDrained
					case "checkpoint":
						return ErrUpgradeCheckpointDependency
					case "cancel_drain":
						cancel()
					}
					drained = true
					return nil
				},
				revalidate: func(context.Context) error {
					if !drained {
						t.Fatal("revalidation without drain")
					}
					if name == "expire_revalidation" {
						now = c.f.a.ExpiresAt
					}
					revalidated = true
					return nil
				},
			}
			syncs, calls := 0, 0
			syncFile := func(f *os.File) error {
				syncs++
				if syncs > 2 || f.Name() != []string{record, attempt}[syncs-1] {
					t.Fatal("wrong sync order", f.Name())
				}
				if name == "record_sync" && syncs == 1 || name == "directory_sync" && syncs == 2 {
					return unix.EIO
				}
				journalOK(t, f.Sync())
				if syncs == 2 {
					switch name {
					case "expire_sync":
						now = c.f.a.ExpiresAt
					case "intent_replaced":
						replace(filepath.Join(base, freezeIntentName))
					case "cancel_sync":
						cancel()
					case "lost_lock":
						journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
					}
				}
				return nil
			}
			var advanced *upgradeJournalSnapshot
			finish := func(step context.Context, prefix *freezePrefix, stable func(context.Context) error) error {
				calls++
				if !revalidated || calls != 1 || prefix.verify(data) != nil || stable == nil {
					t.Fatal("invalid handoff")
				}
				stage, err := pinTerminalStage(data, stageDir)
				journalOK(t, err)
				switch name {
				case "stale_prefix":
					replace(filepath.Join(attempt, "admission_closed.json"))
				case "stage_residue":
					journalOK(t, exclusive(filepath.Join(stagePath, "residue"), []byte("retain"), 0600))
				}
				advanced, err = commitHelperQuiescent(step, prefix, stage, tail.Proof, plan, stable, syncFile)
				return err
			}
			err = runForwardFreezeThen(ctx, data, dir, reviewed, authenticated, c.f.e, helper, clock, publish, w, finish)
			wantCalls, wantSyncs, wantErr := 1, 2, ErrRecoveryRequired
			switch name {
			case "stable":
				wantErr = nil
				actual, e := scanUpgradeRecords(data)
				journalOK(t, e)
				if !reflect.DeepEqual(actual, advanced) {
					t.Fatal("wrong successor snapshot")
				}
				_, _, e = nextStartRecord(data, advanced, tail.Proof, plan, 4)
				journalOK(t, e)
			case "drain", "checkpoint", "thaw", "cancel_drain", "expire_revalidation":
				wantCalls, wantSyncs = 0, 0
				if name == "drain" {
					wantErr = ErrUpgradeRuntimeNotDrained
				}
				if name == "checkpoint" {
					wantErr = ErrUpgradeCheckpointDependency
				}
			case "stale_prefix", "stage_residue":
				wantSyncs = 0
			case "record_sync":
				wantSyncs = 1
			}
			if err != wantErr || calls != wantCalls || syncs != wantSyncs || err != nil && advanced != nil {
				t.Fatal("unexpected handoff result", err, calls, syncs)
			}
			raw, readErr := os.ReadFile(record)
			if wantSyncs == 0 {
				if !os.IsNotExist(readErr) {
					t.Fatal("premature quiescence record")
				}
			} else if readErr != nil || string(raw) != tail.Records["helper_quiescent.json"] {
				t.Fatal("lost quiescence evidence", readErr)
			}
			for _, path := range []string{filepath.Join(attempt, "helper_stopped.json"), c.j.pending} {
				if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatal("advanced past quiescence", err)
				}
			}
		})
	}
}
