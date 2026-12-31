package serviceinstall

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestActiveRollbackPredecessor(t *testing.T) {
	proof := upgradeHistoricalProof{upgradePlanEvidence: newUpgradeFixture(t).e}
	want := map[int]string{6: "swap_intent", 7: "swapped", 8: "helper_started", 9: "helper_verified"}
	for count := 0; count <= 13; count++ {
		if got := activeRollbackPredecessor(proof, count); got != want[count] {
			t.Fatalf("prefix %d returned %q", count, got)
		}
	}
	proof.Compat.Record.NodeRollbackFloor = "v1.4.0"
	if activeRollbackPredecessor(proof, 6) != "swap_intent" || activeRollbackPredecessor(proof, 7) != "" {
		t.Fatal("candidate floor applied at the wrong stage")
	}
	proof.DataFloor = "invalid"
	if activeRollbackPredecessor(proof, 6) != "" {
		t.Fatal("invalid floor admitted")
	}
	proof.Compat = nil
	if activeRollbackPredecessor(proof, 6) != "" {
		t.Fatal("missing compatibility record admitted")
	}
}

// Bind each risk to the release and grant before constructing a journal.
// The candidate's own floor applies only after it could have started.
func restoreRiskFixture(t *testing.T, fault string) lockedCatalogFixture {
	t.Helper()
	return newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
		switch fault {
		case "state_writer":
			f.e.Compat.Record.HelperStartWritesState = true
		case "data_floor":
			f.e.DataFloor = "v1.4.0"
		case "candidate_floor":
			f.e.Compat.Record.NodeRollbackFloor = "v1.4.0"
		}
	})
}

func TestRestoreStoppedSwap(t *testing.T) {
	for _, fault := range []string{"mixed", "state_writer", "data_floor", "candidate_floor", "reopen", "backup", "units_pin", "config_pin", "authority", "late_journal", "late_files", "verify", "reload", "transition",
		"reload_authority", "reload_marker", "reload_files", "reload_transition"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			c := restoreRiskFixture(t, fault)
			retain := fault == "state_writer" || fault == "data_floor"
			data := c.j.data
			prior, tail := interruptedUpgradeFixture(t, c.f, 6)
			pins, err := c.s.initialPins(ctx, upgradeSnapshot{
				InstallIntentSHA256:  hash(installIntentBytes(tail.Proof.Installed)),
				InstallReceiptSHA256: c.f.b.FromReceiptSHA256,
			})
			journalOK(t, err)
			agent := filepath.Join(t.TempDir(), "node-agent")
			journalOK(t, exclusive(agent, []byte("new"), 0555))
			var st unix.Stat_t
			journalOK(t, unix.Stat(agent, &st))
			var plan upgradeJournalPlan
			if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) {
				t.Fatal("plan")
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
			p := tail.Proof.Installed
			const preflight = configRoot + "/preflight.json"
			body, err := DeriveTeardownFile(p, preflight, []byte(c.f.initial.HelperPreflight))
			journalOK(t, err)
			old := map[string]upgradeBackupFile{
				unitPath(helperUnitName): {body: p.HelperUnit, mode: 0644},
				unitPath(nodeUnitName):   {body: p.NodeUnit, mode: 0644},
				preflight:                {body: string(body), mode: 0600},
			}
			// Service locks verify every ancestor, including the test parent.
			files := pinnedUpgradeFormDirectories(t, old, old, func() string { return rootFixture(t) })
			roots, err := lockUpgradeServiceRoots(data, files.units, files.config, files.units.Name(), files.config.Name())
			journalOK(t, err)
			defer roots.close()
			before, err := files.scan(ctx)
			journalOK(t, err)
			target, ok := upgradedPlan(p, tail.Proof.Manifest)
			if !ok {
				t.Fatal("target")
			}
			helper := filepath.Join(files.units.Name(), helperUnitName)
			journalOK(t, os.WriteFile(helper, []byte(target.HelperUnit), 0644))
			reopen := func() { journalOK(t, exclusive(filepath.Join(dir, "admission_reopen_intent.json"), []byte("{"), 0600)) }
			switch fault {
			case "reopen":
				reopen()
			case "backup":
				journalOK(t, os.WriteFile(filepath.Join(files.backups.Name(), helperUnitName), []byte("drift"), 0644))
			}
			intent := filepath.Join(dir, "rollback_intent.json")
			reloads := 0
			check := func(context.Context) error {
				if retain {
					t.Fatal("entered recovery with unsafe state")
				}
				return nil
			}
			revalidate := func(context.Context) error {
				if fault == "authority" || fault == "reload_authority" && reloads > 0 {
					return ErrRecoveryRequired
				}
				if _, e := os.Stat(intent); e == nil {
					switch fault {
					case "late_journal":
						reopen()
					case "late_files":
						journalOK(t, os.WriteFile(helper, []byte("drift"), 0644))
					}
				}
				return nil
			}
			stopped := rollbackUnits{bootID: tail.Proof.Generation.BootID, nodeChanged: 10, helperChanged: 11}
			manager := upgradeSwapReload{
				showReload: func(context.Context, string) ([]byte, error) { return []byte("NeedDaemonReload=no\n"), nil },
				verify: func(context.Context, string) error {
					if fault == "verify" {
						return ErrRecoveryRequired
					}
					return nil
				},
				reload: func(context.Context) error {
					reloads++
					live, e := files.scan(ctx)
					journalOK(t, e)
					if !maps.Equal(live.files[1], old) || !maps.Equal(live.stamps[0], before.stamps[0]) {
						t.Fatal("reload before restore")
					}
					switch fault {
					case "reload_marker":
						journalOK(t, exclusive(c.j.pending, []byte("retain"), 0600))
					case "reload_files":
						journalOK(t, os.WriteFile(helper, []byte("drift"), 0644))
					}
					if fault == "reload" || strings.HasPrefix(fault, "reload_") {
						return ErrRecoveryRequired
					}
					return nil
				},
				observe: func(_ context.Context, installed Plan) (rollbackUnits, error) {
					if !reflect.DeepEqual(installed, p) {
						t.Fatal("wrong release")
					}
					now := stopped
					if (fault == "transition" || fault == "reload_transition") && reloads > 0 {
						now.helperChanged++
					}
					return now, nil
				},
			}
			in := upgradeCompletionInput{stage: stage, initial: c.f.initial, backups: files.backups, pins: pins, target: interruptedStamp(st)}
			for i := range 6 {
				in.prior = append(in.prior, tail.Proof.IntentTime.Add(time.Duration(i)*time.Second))
			}
			input := *files
			changedPin := fault == "units_pin" || fault == "config_pin"
			var interrupted upgradeFormScan
			if changedPin || retain {
				interrupted, err = files.scan(ctx)
				journalOK(t, err)
			}
			if changedPin {
				// The same directory through another descriptor passes the file
				// review, but cannot be used by the locked replacement writer.
				pin := &input.units
				if fault == "config_pin" {
					pin = &input.config
				}
				other, e := os.Open((*pin).Name())
				journalOK(t, e)
				defer other.Close()
				*pin = other
			}
			start := time.Now().UTC()
			after, err := restoreStoppedSwap(ctx, roots, input, before, in, tail.Proof, plan, held, stopped, check, revalidate, manager)
			if fault == "mixed" || fault == "candidate_floor" {
				journalOK(t, err)
				current, e := scanUpgradeRecords(data)
				journalOK(t, e)
				if !reflect.DeepEqual(current, after.journal) {
					t.Fatal("journal")
				}
				tail.Records = current.records[tail.Directory]
				journalOK(t, checkUpgradeRollbackIntent(prior, tail))
			} else if err != ErrRecoveryRequired || after != nil {
				t.Fatal("unsafe result", err)
			}
			raw, readErr := os.ReadFile(filepath.Join(dir, "receipt.json"))
			if fault == "verify" || fault == "reload" {
				journalOK(t, readErr)
				rollback, e := os.ReadFile(intent)
				journalOK(t, e)
				var receipt upgradegrant.RollbackFailureReceipt
				var last upgradeJournalStage
				if !canonicalUpgradeRecord(string(rollback), &last) || !canonicalUpgradeRecord(string(raw), &receipt) || !receipt.Valid() ||
					receipt.Outcome != "rollback_failed" || receipt.Binding != last.Binding || receipt.LastStageSHA256 != hash(rollback) ||
					len(receipt.Stages) != 7 || receipt.Stages[6] != "rollback_intent" ||
					!slices.Equal(receipt.Evidence.StageTimes[:6], in.prior) || receipt.Evidence.StageTimes[6].Before(start) ||
					receipt.Evidence.StageTimes[6].After(time.Now().UTC()) {
					t.Fatal("invalid manager failure receipt")
				}
			} else if !os.IsNotExist(readErr) {
				t.Fatal("unexpected receipt", readErr)
			}
			if fault == "reload_marker" {
				retained, e := os.ReadFile(c.j.pending)
				journalOK(t, e)
				if string(retained) != "retain" {
					t.Fatal("marker changed")
				}
			}
			wantReload := fault == "mixed" || fault == "candidate_floor" || fault == "reload" || fault == "transition" || strings.HasPrefix(fault, "reload_")
			if reloads > 1 || (reloads == 1) != wantReload {
				t.Fatal("reloads", reloads)
			}
			_, e := os.Stat(intent)
			if changedPin || retain {
				_, _, confirmErr := files.confirm(ctx, interrupted)
				journalOK(t, confirmErr)
				current, scanErr := scanUpgradeRecords(data)
				journalOK(t, scanErr)
				if !reflect.DeepEqual(current, held) {
					t.Fatal("journal changed after recovery refusal")
				}
			}
			wantIntent := !changedPin && !retain && fault != "reopen" && fault != "backup" && fault != "authority"
			if wantIntent && e != nil || !wantIntent && !os.IsNotExist(e) {
				t.Fatal("intent", e)
			}
			if !wantReload && fault != "verify" {
				live, e := os.ReadFile(helper)
				journalOK(t, e)
				want := target.HelperUnit
				if fault == "late_files" {
					want = "drift"
				}
				if string(live) != want {
					t.Fatal("unexpected restoration")
				}
			}
		})
	}
}
