package serviceinstall

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

func TestRollbackIntentRecord(t *testing.T) {
	stages := upgradegrant.CompletedStages()
	for n, name := range append([]string{"plan"}, stages...) {
		t.Run(name, func(t *testing.T) {
			testRollbackIntentRecord(t, n, "")
		})
	}
	for _, fault := range []string{
		"wrong_prefix", "stale_snapshot", "existing_record", "rollback_failed", "receipt", "empty_reopen", "torn_reopen",
		"stage_residue", "existing_marker", "ack_temp", "revoked", "lost_authority", "late_authority", "canceled",
		"late_cancel", "record_sync", "attempt_sync", "record_replaced", "late_marker", "late_reopen", "lost_lock",
	} {
		t.Run(fault, func(t *testing.T) {
			testRollbackIntentRecord(t, 9, fault)
		})
	}
}

func testRollbackIntentRecord(t *testing.T, n int, fault string) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := newLockedCatalogFixture(t, "initial")
	data := c.j.data
	prior, tail := interruptedUpgradeFixture(t, c.f, n)
	var plan upgradeJournalPlan
	if !canonicalUpgradeRecord(tail.Records["plan.json"], &plan) {
		t.Fatal("invalid fixture plan")
	}
	const intent = "rollback_intent.json"
	const reopen = "admission_reopen_intent.json"
	dir := filepath.Join(data.Name(), "service-upgrade", tail.Directory)
	destination := filepath.Join(dir, intent)
	journalOK(t, os.MkdirAll(dir, 0700))
	expected := maps.Clone(tail.Records)
	if n >= 6 && n <= 9 {
		addRollbackIntent(t, tail, upgradegrant.CompletedStages()[n-1])
	}
	switch fault {
	case "wrong_prefix":
		expected["helper_verified.json"] = expected["helper_started.json"]
	case "existing_record":
		expected[intent] = "retain"
	case "rollback_failed", "receipt":
		expected[fault+".json"] = "retain"
	case "torn_reopen":
		expected[reopen] = "{"
	}
	for name, body := range expected {
		journalOK(t, exclusive(filepath.Join(dir, name), []byte(body), 0600))
	}
	stagePath := filepath.Join(data.Name(), terminalStageName)
	journalOK(t, os.Mkdir(stagePath, 0700))
	stageDir, err := os.Open(stagePath)
	journalOK(t, err)
	defer stageDir.Close()
	s, err := pinTerminalStage(data, stageDir)
	journalOK(t, err)
	before, err := scanUpgradeRecords(data)
	journalOK(t, err)
	original, err := scanUpgradeRecords(data)
	journalOK(t, err)
	replace := func(name string) {
		t.Helper()
		path := filepath.Join(dir, name)
		journalOK(t, exclusive(path+".new", []byte(tail.Records[name]), 0600))
		journalOK(t, os.Rename(path+".new", path))
	}
	var retain string
	switch fault {
	case "stale_snapshot":
		replace("helper_verified.json")
	case "empty_reopen":
		expected[reopen] = ""
		journalOK(t, exclusive(filepath.Join(dir, reopen), nil, 0600))
	case "stage_residue":
		retain = filepath.Join(stagePath, "residue")
	case "existing_marker":
		retain = c.j.pending
	case "ack_temp":
		retain = filepath.Join(filepath.Dir(c.j.pending), nodeHealthAckName+".tmp")
	case "revoked":
		retain = filepath.Join(filepath.Dir(c.j.pending), "revoked.json")
	case "canceled":
		cancel()
	}
	if retain != "" {
		journalOK(t, exclusive(retain, []byte("retain"), 0600))
	}
	syncs := 0
	check := func(context.Context) error {
		if fault == "lost_authority" || fault == "late_authority" && syncs == 2 {
			return ErrRecoveryRequired
		}
		return nil
	}
	syncFile := func(file *os.File) error {
		syncs++
		if syncs > 2 || file.Name() != []string{destination, dir}[syncs-1] {
			t.Fatal("wrong sync order", syncs)
		}
		journalOK(t, file.Sync())
		if syncs == 1 {
			if fault == "record_sync" {
				return ErrRecoveryRequired
			}
			return nil
		}
		switch fault {
		case "attempt_sync":
			return ErrRecoveryRequired
		case "late_cancel":
			cancel()
		case "record_replaced":
			replace(intent)
		case "late_marker":
			retain = c.j.pending
			journalOK(t, exclusive(retain, []byte("retain"), 0600))
		case "late_reopen":
			expected[reopen] = "{"
			journalOK(t, exclusive(filepath.Join(dir, reopen), []byte(expected[reopen]), 0600))
		case "lost_lock":
			journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
		}
		return nil
	}
	after, err := recordRollbackIntent(ctx, s, before, tail.Proof, plan, check, syncFile)
	if !reflect.DeepEqual(before, original) {
		t.Fatal("mutated authenticated snapshot")
	}
	want := 0
	if fault == "" && n >= 6 && n <= 9 {
		want = 2
		journalOK(t, err)
		current, err := scanUpgradeRecords(data)
		journalOK(t, err)
		if !reflect.DeepEqual(current, after) || !maps.Equal(tail.Records, after.records[tail.Directory]) {
			t.Fatal("incorrect rollback snapshot")
		}
		tail.Records = after.records[tail.Directory]
		journalOK(t, checkUpgradeRollbackIntent(prior, tail))
		if retry, err := recordRollbackIntent(ctx, s, after, tail.Proof, plan, check, syncFile); err != ErrRecoveryRequired || retry != nil {
			t.Fatal("accepted repeated rollback intent", err)
		}
	} else if err != ErrRecoveryRequired || after != nil {
		t.Fatal("uncertain rollback returned usable evidence", err)
	}
	switch fault {
	case "record_sync":
		want = 1
	case "attempt_sync", "late_cancel", "late_authority", "record_replaced", "late_marker", "late_reopen", "lost_lock":
		want = 2
	}
	if syncs != want {
		t.Fatal("unexpected sync count", syncs, want)
	}
	if want != 0 {
		expected[intent] = tail.Records[intent]
	}
	entries, err := os.ReadDir(dir)
	journalOK(t, err)
	if len(entries) != len(expected) {
		t.Fatal("unexpected attempt inventory", entries)
	}
	for name, body := range expected {
		got, err := os.ReadFile(filepath.Join(dir, name))
		journalOK(t, err)
		if string(got) != body {
			t.Fatal("incorrect journal evidence", name)
		}
	}
	if retain != "" {
		body, err := os.ReadFile(retain)
		journalOK(t, err)
		if string(body) != "retain" {
			t.Fatal("overwrote existing evidence")
		}
	}
	if retain != c.j.pending {
		if _, err := os.Lstat(c.j.pending); !os.IsNotExist(err) {
			t.Fatal("unexpected pending marker", err)
		}
	}
}

func TestRollbackSwapReview(t *testing.T) {
	for _, fault := range []string{"mixed", "residue", "backup_replaced", "unknown", "late_change"} {
		t.Run(fault, func(t *testing.T) {
			c := newLockedCatalogFixture(t, "initial")
			_, tail := interruptedUpgradeFixture(t, c.f, 6)
			p := tail.Proof.Installed
			const preflight = configRoot + "/preflight.json"
			body, err := DeriveTeardownFile(p, preflight, []byte(c.f.initial.HelperPreflight))
			journalOK(t, err)
			old := map[string]upgradeBackupFile{
				unitPath(helperUnitName): {body: p.HelperUnit, mode: 0644},
				unitPath(nodeUnitName):   {body: p.NodeUnit, mode: 0644},
				preflight:                {body: string(body), mode: 0600},
			}
			files := pinnedUpgradeFormFixture(t, old, old)
			before, err := files.scan(t.Context())
			journalOK(t, err)
			target, ok := upgradedPlan(p, tail.Proof.Manifest)
			if !ok {
				t.Fatal("target")
			}
			helper := filepath.Join(files.units.Name(), helperUnitName)
			journalOK(t, os.WriteFile(helper, []byte(target.HelperUnit), 0644))
			switch fault {
			case "residue":
				journalOK(t, exclusive(filepath.Join(files.config.Name(), "preflight.json.upgrade-"+tail.Reviewed), []byte("retain"), 0600))
			case "backup_replaced":
				path := filepath.Join(files.backups.Name(), helperUnitName)
				journalOK(t, exclusive(path+".new", []byte(p.HelperUnit), 0644))
				journalOK(t, os.Rename(path+".new", path))
			case "unknown":
				journalOK(t, os.WriteFile(helper, []byte("unknown"), 0644))
			}
			_, confirm, err := files.rollbackSwapReview(t.Context(), before, tail.Proof, tail.Records, c.f.initial)
			if fault == "mixed" || fault == "late_change" {
				journalOK(t, err)
				if fault == "late_change" {
					journalOK(t, os.WriteFile(helper, []byte(p.HelperUnit), 0644))
				}
				err = confirm(t.Context())
				if fault == "mixed" {
					journalOK(t, err)
					return
				}
			}
			if err != ErrRecoveryRequired {
				t.Fatal("unsafe review", err)
			}
		})
	}
}
