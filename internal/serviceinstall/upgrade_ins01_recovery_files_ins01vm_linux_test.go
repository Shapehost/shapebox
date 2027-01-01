//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch && ins01interrupt && ins01crash && !ins01rollback && !ins01fleet

package serviceinstall

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

// Exercise the actual exclusive append, original-file replacement, and
// directory syncs in disposable roots. Only manager I/O and the supervisor
// observations are substituted. Never issue systemd commands from a test.
func TestINS01CrashRestoreFiles(t *testing.T) {
	t.Setenv("TMPDIR", rootFixture(t))
	for _, name := range []string{"restored", "retained backup replaced", "wrong predecessor", "loss after intent",
		"uncertain reload", "stale after reload", "stopped units changed", "pending"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			f := newSwappedTest(t)
			backup, _, _ := f.installForms(t)
			c := f.bind(t)
			data, scope := f.catalog.j.data, f.owner.scope
			roots, err := lockUpgradeServiceRoots(data, c.in.roots.units, c.in.roots.config, c.in.roots.units.Name(), c.in.roots.config.Name())
			journalOK(t, err)
			defer roots.close()
			files, err := c.in.roots.openForms(data, scope.reviewed, false)
			journalOK(t, err)
			defer files.backups.Close()
			dirs := upgradeJournalSnapshot{stamps: make(map[string]upgradeJournalStamp)}
			staged, err := dirs.open(data, terminalStageName, true)
			journalOK(t, err)
			defer staged.Close()
			stage, err := pinTerminalStage(data, staged)
			journalOK(t, err)
			history, err := c.signedHistory(ctx, c.journal, scope.reviewed)
			journalOK(t, err)
			in := upgradeCompletionInput{stage: stage, target: c.files.releases.target[1], reviewed: scope.reviewed,
				initial: c.in.catalog.Initial, backups: files.backups, pins: history.pins, settled: history.settled, prior: c.stageTimes[:]}
			r := &ins01CrashRestore{roots: roots, files: files, in: in, input: c.in, proof: c.proof, plan: c.plan,
				source: c.in.catalog.modernSource(history.pins.manifestSHA256), issuer: history.head, stopped: c.stopped}
			held := func(step context.Context) error {
				if upgradeReviewExpired(step) || !roots.intact() || !stage.intact() {
					return ErrRecoveryRequired
				}
				return nil
			}
			r.held = held
			dir := c.journal.attempts[0]
			stopped := func(step context.Context) error {
				scan, err := scanUpgradeJournal(data, nil)
				if err != nil || name == "loss after intent" && scan.records[dir]["rollback_intent.json"] != "" {
					return ErrRecoveryRequired
				}
				return held(step)
			}
			swapped, err := files.scan(ctx)
			journalOK(t, err)
			switch name {
			case "retained backup replaced":
				b, err := os.ReadFile(backup)
				journalOK(t, err)
				journalOK(t, exclusive(backup+".new", b, 0644))
				journalOK(t, os.Rename(backup+".new", backup))
			case "wrong predecessor":
				c.lastStage = hash(nil)
			case "pending":
				journalOK(t, exclusive(f.catalog.j.pending, nil, 0600))
			}
			var verifies, reloads int
			manager := upgradeSwapReload{
				verify: func(step context.Context, path string) error {
					verifies++
					tail, err := r.tail(step)
					if err != nil || len(tail.Records) != 9 || tail.Records["receipt.json"] != "" ||
						r.restored.intentAt.Before(c.lastTime) || !maps.Equal(r.restored.forms.files[1], swapped.files[0]) ||
						path != unitPath(nodeUnitName) && path != unitPath(helperUnitName) {
						t.Fatal("manager saw an incomplete restore")
					}
					return nil
				},
				observe: func(context.Context, Plan) (rollbackUnits, error) {
					u := r.stopped.units
					if name == "stopped units changed" {
						u.helperChanged++
					}
					return u, nil
				},
				reload: func(context.Context) error {
					reloads++
					if name == "uncertain reload" {
						return ErrRecoveryRequired
					}
					return nil
				},
				showReload: func(context.Context, string) ([]byte, error) {
					if name == "stale after reload" {
						return []byte("NeedDaemonReload=yes\n"), nil
					}
					return []byte("NeedDaemonReload=no\n"), nil
				},
			}
			err = r.restoreFiles(ctx, &c, stopped, manager)
			if name == "restored" {
				journalOK(t, err)
				journalOK(t, r.stable(ctx))
			} else if err != ErrRecoveryRequired {
				t.Fatal("accepted uncertain restore")
			}
			after, err := scanUpgradeRecords(data)
			journalOK(t, err)
			final, err := files.scan(ctx)
			journalOK(t, err)
			records := after.records[dir]
			if records["receipt.json"] != "" || records["admission_reopen_intent.json"] != "" || records["helper_started.json"] != "" ||
				records["swapped.json"] != c.journal.records[dir]["swapped.json"] || !stage.intact() || !roots.intact() {
				t.Fatal("unexpected terminal, forward progress or loss of lock")
			}
			switch name {
			case "retained backup replaced", "wrong predecessor", "pending":
				if !reflect.DeepEqual(after, c.journal) || !maps.Equal(final.files[1], swapped.files[1]) || verifies != 0 || reloads != 0 {
					t.Fatal("wrote before authenticating the swap")
				}
			case "loss after intent":
				if len(records) != 9 || records["rollback_intent.json"] == "" || !reflect.DeepEqual(final, swapped) || verifies != 0 || reloads != 0 {
					t.Fatal("continued after losing the stopped guard")
				}
			default:
				wantReloads := 1
				if name == "stopped units changed" {
					wantReloads = 0
				}
				if len(records) != 9 || records["rollback_intent.json"] == "" || !maps.Equal(final.files[1], swapped.files[0]) ||
					!maps.Equal(final.stamps[0], swapped.stamps[0]) || verifies != 2 || reloads != wantReloads ||
					!reflect.DeepEqual(r.restored.journal, after) || !reflect.DeepEqual(final, r.restored.forms) {
					t.Fatal("wrong durable intent, backups, restored files or manager count", verifies, reloads)
				}
				if r.restoreFiles(ctx, &c, stopped, manager) != ErrRecoveryRequired || reloads != wantReloads {
					t.Fatal("repeated a restore or reload")
				}
				path := filepath.Join(data.Name(), "service-upgrade", dir, "rollback_intent.json")
				journalOK(t, exclusive(path+".new", []byte(records["rollback_intent.json"]), 0600))
				journalOK(t, os.Rename(path+".new", path))
				if _, err := r.tail(ctx); err != ErrRecoveryRequired {
					t.Fatal("accepted a copied intent")
				}
			}
		})
	}
}
