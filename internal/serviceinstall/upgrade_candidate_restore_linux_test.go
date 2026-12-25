package serviceinstall

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestRecoverStartedCandidate(t *testing.T) {
	for _, fault := range []string{"success", "intent", "lost_reply", "late_journal", "reload"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			c := newLockedCatalogFixture(t, "initial")
			data := c.j.data
			prior, tail := interruptedUpgradeFixture(t, c.f, 8)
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
			target, ok := upgradedPlan(p, tail.Proof.Manifest)
			if !ok {
				t.Fatal("target")
			}
			from, to, ok := upgradedPreflights(p, target, c.f.initial)
			if !ok {
				t.Fatal("preflights")
			}
			old := map[string]upgradeBackupFile{
				unitPath(helperUnitName): {body: p.HelperUnit, mode: 0644},
				unitPath(nodeUnitName):   {body: p.NodeUnit, mode: 0644},
				preflight:                {body: string(from), mode: 0600},
			}
			next := map[string]upgradeBackupFile{
				unitPath(helperUnitName): {body: target.HelperUnit, mode: 0644},
				unitPath(nodeUnitName):   {body: target.NodeUnit, mode: 0644},
				preflight:                {body: string(to), mode: 0600},
			}
			files := pinnedUpgradeFormDirectories(t, old, next, func() string { return rootFixture(t) })
			roots, err := lockUpgradeServiceRoots(data, files.units, files.config, files.units.Name(), files.config.Name())
			journalOK(t, err)
			defer roots.close()
			swapped, err := files.scan(ctx)
			journalOK(t, err)
			in := upgradeCompletionInput{stage: stage, initial: c.f.initial, backups: files.backups, forms: swapped}
			boot := tail.Proof.Generation.BootID
			previous := stoppedGroupSample{
				units:  rollbackUnits{bootID: boot, nodeChanged: 10, helperChanged: 20},
				groups: [5]uint64{1, 2, 0, tail.Proof.Generation.CgroupInode},
			}
			stopped := previous
			stopped.units.helperChanged = 110
			stopped.groups[3] = 0
			node, helper, _ := expectedStoppedUnits(target)
			helper.MainPID = 42
			candidate := stoppedUpgradeUnits{
				node:    upgradeUnitObservation{ServiceState: node, changed: 10},
				helper:  upgradeUnitObservation{ServiceState: helper, changed: 40, started: 30, invocation: "0123456789abcdef0123456789abcdef", control: helperMemoryCgroup},
				bootID:  boot,
				meminfo: fmt.Sprintf("MemTotal: %d kB\n", tail.Proof.Host.MemoryTotalBytes/1024),
				process: upgradeHelperProcess{pid: 42, start: 17, digest: target.Agent.SHA256, executable: upgradeJournalStamp{Dev: 1, Ino: 3, Size: plan.Binding.TargetAgentSize}},
			}
			reopen := func() { journalOK(t, exclusive(filepath.Join(dir, "admission_reopen_intent.json"), []byte("{"), 0600)) }
			if fault == "intent" {
				reopen()
			}
			var stops, reloads int
			h := helperStop{
				before: func(context.Context) (stoppedUpgradeUnits, error) {
					if stops != 0 {
						t.Fatal("running read after stop")
					}
					return candidate, nil
				},
				check: func(context.Context) error {
					if !roots.intact() {
						return ErrRecoveryRequired
					}
					return nil
				},
				clock: func() (uint64, error) {
					if stops == 0 {
						return 100, nil
					}
					return 120, nil
				},
				stop: func(step context.Context) error {
					stops++
					if deadline, ok := step.Deadline(); !ok || time.Until(deadline) > 40*time.Second || stops != 1 {
						t.Fatal("unbounded or repeated stop")
					}
					current, e := scanUpgradeRecords(data)
					journalOK(t, e)
					tail.Records = current.records[tail.Directory]
					journalOK(t, checkUpgradeRollbackIntent(prior, tail))
					switch fault {
					case "lost_reply":
						return ErrRecoveryRequired
					case "late_journal":
						reopen()
					}
					return nil
				},
				after: func(context.Context) (stoppedGroupSample, error) {
					if stops != 1 || fault == "lost_reply" {
						t.Fatal("unconfirmed stop")
					}
					return stopped, nil
				},
				record: func(context.Context, func(context.Context) error) error {
					t.Fatal("forward record during rollback")
					return nil
				},
			}
			manager := upgradeSwapReload{
				verify: func(context.Context, string) error { return nil },
				reload: func(context.Context) error {
					reloads++
					live, e := files.scan(ctx)
					journalOK(t, e)
					if stops != 1 || !maps.Equal(live.files[1], old) {
						t.Fatal("reload before stop and restore")
					}
					if fault == "reload" {
						return ErrRecoveryRequired
					}
					return nil
				},
				observe: func(_ context.Context, installed Plan) (rollbackUnits, error) {
					if !reflect.DeepEqual(installed, p) {
						t.Fatal("wrong release")
					}
					return stopped.units, nil
				},
			}
			revalidate := func(context.Context) error { return nil }
			after, sample, err := recoverStartedCandidate(ctx, roots, *files, swapped, in, tail.Proof, plan, held, previous, candidate, 4, h, revalidate, manager)
			if fault == "success" {
				journalOK(t, err)
				current, e := scanUpgradeRecords(data)
				journalOK(t, e)
				if after == nil || !reflect.DeepEqual(current, after.journal) || sample != stopped || !maps.Equal(after.forms.files[1], old) {
					t.Fatal("missing recovery evidence")
				}
			} else if err != ErrRecoveryRequired || after != nil || sample != (stoppedGroupSample{}) {
				t.Fatal("unsafe recovery result", err)
			}
			if (stops == 1) != (fault != "intent") || reloads > 1 || (reloads == 1) != (fault == "success" || fault == "reload") {
				t.Fatal("dispatch counts", stops, reloads)
			}
			if reloads == 0 {
				_, _, err = files.confirm(ctx, swapped)
				journalOK(t, err)
			}
		})
	}
}
