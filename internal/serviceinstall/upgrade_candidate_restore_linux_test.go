package serviceinstall

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestRecoverStartedCandidate(t *testing.T) {
	for _, fault := range []string{"success", "state_writer", "data_floor", "candidate_floor", "missing_resources", "resources_before_append", "resources_after_append", "resources_before_stop", "intent", "lost_reply", "late_journal", "verify", "reload", "reload_authority", "reload_marker", "reload_files"} {
		t.Run(fault, func(t *testing.T) {
			ctx := t.Context()
			c := restoreRiskFixture(t, fault)
			data := c.j.data
			prior, tail := interruptedUpgradeFixture(t, c.f, 8)
			if tail.Proof.Generation.ResourceEnvelope == nil {
				t.Fatal("candidate fixture requires a resource envelope")
			}
			pins, err := c.s.initialPins(ctx, upgradeSnapshot{
				InstallIntentSHA256:  hash(installIntentBytes(tail.Proof.Installed)),
				InstallReceiptSHA256: c.f.b.FromReceiptSHA256,
			})
			journalOK(t, err)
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
			agent := filepath.Join(t.TempDir(), "node-agent")
			journalOK(t, exclusive(agent, []byte("new"), 0555))
			var st unix.Stat_t
			journalOK(t, unix.Stat(agent, &st))
			in := upgradeCompletionInput{stage: stage, initial: c.f.initial, backups: files.backups, forms: swapped, target: interruptedStamp(st), pins: pins}
			for i := range 8 {
				in.prior = append(in.prior, tail.Proof.IntentTime.Add(time.Duration(i)*time.Second))
			}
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
				process: upgradeHelperProcess{pid: 42, start: 17, digest: target.Agent.SHA256, executable: in.target},
			}
			reopen := func() { journalOK(t, exclusive(filepath.Join(dir, "admission_reopen_intent.json"), []byte("{"), 0600)) }
			if fault == "intent" {
				reopen()
			}
			var stops, reloads, runningReads int
			var snapshots []bool
			// The initial observation and the pre-append check see the
			// candidate prefix. The durable append and both stop samples
			// must see the exact rollback intent.
			wantSnapshots := []bool{false, false, true, true, true}
			resources := func(step context.Context, expected *upgradeJournalSnapshot, units stoppedUpgradeUnits, device, inode uint64) error {
				if step.Err() != nil || stops != 0 || runningReads != len(snapshots)+1 || expected == nil ||
					units != candidate || device != tail.Proof.Generation.CgroupDevice || inode != 4 {
					t.Fatal("resource check outside the pinned candidate observation")
				}
				appended := expected.records[tail.Directory]["rollback_intent.json"] != ""
				snapshots = append(snapshots, appended)
				if len(snapshots) > len(wantSnapshots) || !slices.Equal(snapshots, wantSnapshots[:len(snapshots)]) {
					t.Fatal("unexpected candidate journal transition", snapshots)
				}
				if !appended && !reflect.DeepEqual(expected, held) {
					t.Fatal("changed candidate prefix trusted before append")
				}
				if fault != "intent" {
					current, e := scanUpgradeRecords(data)
					journalOK(t, e)
					if !reflect.DeepEqual(expected, current) {
						t.Fatal("resource check used stale journal")
					}
				}
				if fault == "resources_before_append" && len(snapshots) == 2 ||
					fault == "resources_after_append" && len(snapshots) == 3 ||
					fault == "resources_before_stop" && len(snapshots) == 5 {
					return ErrRecoveryRequired
				}
				return nil
			}
			if fault == "missing_resources" {
				resources = nil
			}
			h := helperStop{
				before: func(context.Context) (stoppedUpgradeUnits, error) {
					if stops != 0 {
						t.Fatal("running read after stop")
					}
					runningReads++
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
					if !slices.Equal(snapshots, wantSnapshots) || runningReads != len(snapshots) {
						t.Fatal("stop without resource continuity", snapshots)
					}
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
					if stops != 1 || !maps.Equal(live.files[1], old) {
						t.Fatal("reload before stop and restore")
					}
					switch fault {
					case "reload_marker":
						journalOK(t, exclusive(c.j.pending, []byte("retain"), 0600))
					case "reload_files":
						journalOK(t, os.WriteFile(filepath.Join(files.units.Name(), helperUnitName), []byte("drift"), 0644))
					case "success":
						return nil
					}
					return ErrRecoveryRequired
				},
				observe: func(_ context.Context, installed Plan) (rollbackUnits, error) {
					if !reflect.DeepEqual(installed, p) {
						t.Fatal("wrong release")
					}
					return stopped.units, nil
				},
			}
			revalidate := func(context.Context) error {
				if fault == "reload_authority" && reloads != 0 {
					return ErrRecoveryRequired
				}
				return nil
			}
			after, sample, err := recoverStartedCandidate(ctx, roots, *files, swapped, in, tail.Proof, plan, held, previous, candidate, 4, h, revalidate, manager, resources)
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
			wantReload := fault == "success" || fault == "reload" || fault == "reload_authority" || fault == "reload_marker" || fault == "reload_files"
			wantStops := 1
			switch fault {
			case "state_writer", "data_floor", "candidate_floor":
				wantStops = 0
				current, e := scanUpgradeRecords(data)
				journalOK(t, e)
				if runningReads != 0 || len(snapshots) != 0 || !reflect.DeepEqual(current, held) {
					t.Fatal("entered recovery with unsafe state", runningReads, len(snapshots))
				}
			case "intent":
				wantStops = 0
			case "missing_resources", "resources_before_append", "resources_after_append", "resources_before_stop":
				wantStops = 0
				wantReads := map[string]int{"missing_resources": 0, "resources_before_append": 2, "resources_after_append": 3, "resources_before_stop": 5}[fault]
				if runningReads != wantReads || len(snapshots) != wantReads {
					t.Fatal("wrong resource refusal boundary", runningReads, snapshots)
				}
				current, e := scanUpgradeRecords(data)
				journalOK(t, e)
				if wantReads < 3 {
					if !reflect.DeepEqual(current, held) {
						t.Fatal("journal changed before resource approval")
					}
				} else {
					tail.Records = current.records[tail.Directory]
					journalOK(t, checkUpgradeRollbackIntent(prior, tail))
				}
			}
			if stops != wantStops || reloads > 1 || (reloads == 1) != wantReload {
				t.Fatal("dispatch counts", stops, reloads)
			}
			raw, err := os.ReadFile(filepath.Join(dir, "receipt.json"))
			if fault == "verify" || fault == "reload" {
				journalOK(t, err)
				var receipt upgradegrant.RollbackFailureReceipt
				if !canonicalUpgradeRecord(string(raw), &receipt) || !receipt.Valid() || len(receipt.Stages) != 9 ||
					receipt.LastStageSHA256 != hash([]byte(tail.Records["rollback_intent.json"])) ||
					!slices.Equal(receipt.Evidence.StageTimes[:8], in.prior) ||
					receipt.Evidence.Files[len(receipt.Evidence.Files)-1].Inode != st.Ino {
					t.Fatal("wrong rollback failure receipt")
				}
				live, e := files.scan(ctx)
				journalOK(t, e)
				if !maps.Equal(live.files[1], old) {
					t.Fatal("restored service files changed")
				}
			} else if !os.IsNotExist(err) {
				t.Fatal("unexpected failure receipt", err)
			}
			if fault == "reload_marker" {
				marker, e := os.ReadFile(c.j.pending)
				if e != nil || string(marker) != "retain" {
					t.Fatal("marker lost")
				}
			}
			if reloads == 0 && fault != "verify" {
				_, _, err = files.confirm(ctx, swapped)
				journalOK(t, err)
			}
		})
	}
}
