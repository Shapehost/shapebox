package serviceinstall

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUpgradeSwapFiles(t *testing.T) {
	for _, name := range []string{
		"stable", "unmanaged", "residue", "wrong_mode", "partial", "changed_original", "changed_backup", "authority", "canceled",
		"lost_data", "lost_units", "lost_config", "staged_replaced", "late_original", "late_cancel",
		"helper_sync", "node_sync", "forwarding_sync", "preflight_sync", "units_sync", "config_sync",
	} {
		t.Run(name, func(t *testing.T) { testUpgradeFileReplacement(t, name, false) })
	}
}

func TestRestoreUpgradeFiles(t *testing.T) {
	for _, name := range []string{
		"stable", "unmanaged", "mixed", "original", "residue", "changed_original", "changed_backup", "authority", "canceled",
		"lost_data", "lost_units", "lost_config", "staged_replaced", "late_original", "late_backup", "late_cancel",
		"helper_sync", "node_sync", "forwarding_sync", "preflight_sync", "units_sync", "config_sync",
	} {
		t.Run(name, func(t *testing.T) { testUpgradeFileReplacement(t, name, true) })
	}
}

func testUpgradeFileReplacement(t *testing.T, name string, restore bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	root := rootFixture(t)
	pin := func(base string, mode os.FileMode) *os.File {
		t.Helper()
		path := filepath.Join(root, base)
		journalOK(t, os.Mkdir(path, mode))
		journalOK(t, os.Chmod(path, mode))
		f, err := os.Open(path)
		journalOK(t, err)
		t.Cleanup(func() { journalOK(t, f.Close()) })
		return f
	}
	data, units, config := pin("DATA", 0700), pin("units", 0755), pin("config", 0700)
	files := upgradeFormFiles{backups: pin("backups", 0700), units: units, config: config, forwarding: name != "unmanaged"}
	digest := hash([]byte("swap"))
	paths := []string{unitPath(helperUnitName), unitPath(nodeUnitName)}
	if files.forwarding {
		paths = append(paths, unitPath(networkUnitName))
	}
	paths = append(paths, configRoot+"/preflight.json")
	initial := make(map[string]string)
	replacements := make(map[string]upgradeBackupFile)
	var live, staged, backups []string
	for _, path := range paths {
		dir, mode := units, uint32(0644)
		if filepath.Dir(path) == configRoot {
			dir, mode = config, 0600
		}
		base := filepath.Base(path)
		target := filepath.Join(dir.Name(), base)
		backup := filepath.Join(files.backups.Name(), base)
		original, updated := "old "+base, "new "+base
		initial[path] = original
		next := updated
		if restore {
			next = original
			if name != "original" && (name != "mixed" || path == unitPath(helperUnitName)) {
				initial[path] = updated
			}
		}
		journalOK(t, exclusive(backup, []byte(original), os.FileMode(mode)))
		journalOK(t, exclusive(target, []byte(initial[path]), os.FileMode(mode)))
		live = append(live, target)
		staged = append(staged, target+".upgrade-"+digest)
		backups = append(backups, backup)
		replacements[path] = upgradeBackupFile{body: next, mode: mode}
	}
	if name == "residue" {
		journalOK(t, exclusive(staged[len(staged)-1], []byte("retain"), 0600))
	}
	state := filepath.Join(data.Name(), "service-agent")
	if name == "stable" {
		journalOK(t, os.Mkdir(state, 0700))
		journalOK(t, os.Chown(state, int(UID), int(GID)))
	}
	journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	roots, err := lockUpgradeServiceRoots(data, units, config, units.Name(), config.Name())
	journalOK(t, err)
	defer roots.close()
	before, err := files.scan(ctx)
	journalOK(t, err)
	switch name {
	case "wrong_mode":
		replacements[paths[3]] = upgradeBackupFile{body: "invalid", mode: 0644}
	case "partial":
		journalOK(t, os.WriteFile(live[0], []byte(replacements[paths[0]].body), 0644))
		before, err = files.scan(ctx)
		journalOK(t, err)
	case "changed_original":
		journalOK(t, os.WriteFile(live[1], []byte("drift"), 0644))
	case "changed_backup":
		journalOK(t, os.WriteFile(backups[1], []byte("drift"), 0644))
	case "canceled":
		cancel()
	}
	check := func(context.Context) error {
		if name == "authority" {
			return ErrRecoveryRequired
		}
		return nil
	}
	expect := func(path, body string) {
		t.Helper()
		got, err := os.ReadFile(path)
		if err != nil || string(got) != body {
			t.Fatalf("unexpected file %s: %q, want %q (%v)", path, got, body, err)
		}
	}
	syncs := 0
	order := append(append([]string{}, staged...), units.Name(), config.Name())
	fail := map[string]int{"helper_sync": 1, "node_sync": 2, "forwarding_sync": 3, "preflight_sync": 4, "units_sync": 5, "config_sync": 6}
	syncFile := func(f *os.File) error {
		if syncs >= len(order) || f.Name() != order[syncs] {
			t.Fatal("wrong sync order", syncs, f.Name())
		}
		if syncs < len(paths) {
			expect(staged[syncs], replacements[paths[syncs]].body)
			expect(live[syncs], initial[paths[syncs]])
		}
		syncs++
		if fail[name] == syncs {
			return unix.EIO
		}
		journalOK(t, f.Sync())
		if syncs == 1 {
			switch name {
			case "lost_data":
				journalOK(t, unix.Flock(int(data.Fd()), unix.LOCK_UN))
			case "lost_units":
				journalOK(t, unix.Flock(int(roots.units.held.Fd()), unix.LOCK_UN))
			case "lost_config":
				journalOK(t, unix.Flock(int(roots.config.held.Fd()), unix.LOCK_UN))
			case "staged_replaced":
				journalOK(t, exclusive(staged[0]+".other", []byte(replacements[paths[0]].body), 0644))
				journalOK(t, os.Rename(staged[0]+".other", staged[0]))
			case "late_original":
				journalOK(t, os.WriteFile(live[0], []byte("drift"), 0644))
			case "late_backup":
				journalOK(t, os.WriteFile(backups[1], []byte("drift"), 0644))
			case "late_cancel":
				cancel()
			}
		}
		return nil
	}
	var checked []bool
	if name == "stable" {
		// The same agent lock must exclude a second opener before the first
		// write, across every sync and after the final directory sync.
		probe, guarded, release := admissionLockProbe(t, ctx, data, state, strings.Repeat("a", 32), "agent_exclusion", syncFile)
		defer release()
		syncFile = guarded
		checked = make([]bool, len(order)+1)
		check = func(step context.Context) error {
			if err := probe(step); err != nil {
				return err
			}
			checked[syncs] = true
			return nil
		}
	}
	var after upgradeFormScan
	if restore {
		after, err = restoreUpgradeFiles(ctx, roots, files, before, digest, check, syncFile)
	} else {
		after, err = swapUpgradeFiles(ctx, roots, files, before, replacements, digest, check, syncFile)
	}
	wantSyncs, prefix := fail[name], 0
	switch name {
	case "stable", "unmanaged", "mixed", "original":
		journalOK(t, err)
		if !roots.intact() {
			t.Fatal("lost service ownership after swap")
		}
		_, _, err = files.confirm(ctx, after)
		journalOK(t, err)
		if restore {
			if before.dirs[0] != after.dirs[0] || !reflect.DeepEqual(before.stamps[0], after.stamps[0]) || !reflect.DeepEqual(before.files[0], after.files[1]) {
				t.Fatal("backup changed or originals not restored")
			}
			for _, path := range paths {
				if after.stamps[1][path].Ino == before.stamps[1][path].Ino {
					t.Fatal("live file was not replaced", path)
				}
			}
		}
		wantSyncs, prefix = len(order), len(paths)
	default:
		if err != ErrRecoveryRequired || !reflect.DeepEqual(after, upgradeFormScan{}) {
			t.Fatal("returned usable swap evidence", err)
		}
		if wantSyncs > 0 {
			prefix = min(wantSyncs-1, len(paths))
		}
		switch name {
		case "lost_data", "lost_units", "lost_config", "staged_replaced", "late_original", "late_backup", "late_cancel":
			wantSyncs = 1
		}
	}
	if syncs != wantSyncs {
		t.Fatal("unexpected sync count", syncs, wantSyncs)
	}
	for i, ok := range checked {
		if !ok {
			t.Fatal("missing agent exclusion check after sync count", i)
		}
	}
	for i, path := range paths {
		body := initial[path]
		backup := "old " + filepath.Base(path)
		if i < prefix || name == "partial" && i == 0 {
			body = replacements[path].body
		}
		if name == "changed_original" && i == 1 || name == "late_original" && i == 0 {
			body = "drift"
		}
		if (name == "changed_backup" || name == "late_backup") && i == 1 {
			backup = "drift"
		}
		expect(live[i], body)
		expect(backups[i], backup)
		switch {
		case name == "residue" && i == len(paths)-1:
			expect(staged[i], "retain")
		case i == prefix && syncs == prefix+1:
			expect(staged[i], replacements[path].body)
		default:
			if _, err := os.Lstat(staged[i]); !os.IsNotExist(err) {
				t.Fatal("unexpected staged file", i, err)
			}
		}
	}
}
