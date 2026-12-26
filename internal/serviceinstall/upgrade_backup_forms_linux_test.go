package serviceinstall

import (
	"context"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUpgradeBackupFormsLocked(t *testing.T) {
	for _, tc := range []struct {
		name, stage     string
		sample, success bool
	}{
		{"before", "helper_stopped", true, true},
		{"files mixed", "swap_intent", true, true},
		{"files bad backup", "swap_intent", true, false},
		{"files bad unit", "swap_intent", true, false},
		{"files bad preflight", "swap_intent", true, false},
		{"rollback files restart", "swapped", true, false},
		{"rollback files reboot", "swapped", true, false},
		{"rollback files displaced group", "swapped", true, false},
		{"rollback files pending job", "swapped", true, false},
		{"rollback files late replacement", "swapped", true, false},
		{"rollback files service lock lost", "swapped", true, false},
		{"rollback files mixed", "swapped", true, true},
		{"rollback files final backup replacement", "swapped", true, false},
		{"rollback files final live replacement", "swapped", true, false},
		{"rollback files final intent replacement", "swapped", true, false},
		{"rollback files final staged replacement", "swapped", true, false},
		{"rollback files final displaced group", "swapped", true, false},
		{"rollback files final group read error", "swapped", true, false},
		{"rollback files final reboot", "swapped", true, false},
		{"rollback files final transition", "swapped", true, false},
		{"rollback files final pending job", "swapped", true, false},
		{"rollback files final lock lost", "swapped", true, false},
		{"rollback files final cancel", "swapped", true, false},
		{"rollback files after confirmation backup replacement", "swapped", true, false},
		{"rollback files after confirmation live rewrite", "swapped", true, false},
		{"rollback files after confirmation preflight rewrite", "swapped", true, false},
		{"rollback files after confirmation transition", "swapped", true, false},
		{"rollback files after confirmation displaced group", "swapped", true, false},
		{"rollback files after confirmation fifth group changed", "swapped", true, false},
		{"rollback files after confirmation unit read error", "swapped", true, false},
		{"rollback files after confirmation group read error", "swapped", true, false},
		{"rollback files after confirmation lock lost", "swapped", true, false},
		{"rollback files after confirmation cancel", "swapped", true, false},
		{"rollback files bad backup", "swapped", true, false},
		{"rollback files bad unit", "swapped", true, false},
		{"rollback files bad preflight", "swapped", true, false},
		{"rollback partial swap", "swap_intent", true, true},
		{"rollback partial restore", "swapped", true, true},
		{"rollback before reopen", "helper_verified", true, true},
		{"rollback reopened", "admission_reopen_intent", false, false},
		{"rollback risk", "helper_started", false, false},
		// The local floor applies throughout. The target floor applies
		// once the new helper could have started, even without a start record.
		{"rollback floor local before", "swap_intent", false, false},
		{"rollback floor local after", "swapped", false, false},
		{"rollback floor target before", "swap_intent", true, true},
		{"rollback floor target after", "swapped", false, false},
		{"rollback floor equal before", "swap_intent", true, true},
		{"rollback floor equal after", "swapped", true, true},
		{"rollback missing backup", "swapped", true, false},
		{"rollback replaced intent", "swapped", true, false},
		{"rollback lock lost", "swapped", true, false},
		{"rollback missing intent", "swapped", false, false},
		{"forward with rollback intent", "swapped", false, false},
		{"mixed", "swap_intent", true, true},
		{"after", "swapped", true, true},
		{"early", "admission_closed", false, false},
		{"reopened", "admission_reopen_intent", false, false},
		{"risk", "helper_stopped", false, false},
		{"unissued", "swap_intent", false, false},
		{"no observer", "swap_intent", false, false},
		{"no release pin", "swap_intent", false, false},
		{"late replacement", "helper_stopped", true, false},
		{"partial swap", "swapped", true, false},
		{"missing backup", "swap_intent", true, false},
		{"read error", "swap_intent", true, false},
		{"lock lost", "swap_intent", true, false},
		{"cancel", "swap_intent", true, false},
		{"journal changed", "swap_intent", true, false},
		{"missing installed agent", "swap_intent", false, false},
		{"missing staged agent", "swap_intent", false, false},
		{"bad installed digest", "swap_intent", false, false},
		{"bad staged digest", "swap_intent", false, false},
		{"installed replaced", "swap_intent", true, false},
		{"staged replaced", "swap_intent", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
				switch tc.name {
				case "risk", "rollback risk":
					f.e.Compat.Record.HelperStartWritesState = true
				case "rollback floor local before", "rollback floor local after":
					f.e.DataFloor = "v1.4.0"
				case "rollback floor target before", "rollback floor target after":
					f.e.Compat.Record.NodeRollbackFloor = "v1.4.0"
				case "rollback floor equal before", "rollback floor equal after":
					f.e.DataFloor = "v1.3.0+local"
					f.e.Compat.Record.NodeRollbackFloor = "v1.3.0+candidate"
				}
			})
			tail := writeInterruptedPrefix(t, c, tc.stage)
			rollback := strings.HasPrefix(tc.name, "rollback ")
			intentPath := filepath.Join(c.j.data.Name(), "service-upgrade", tail.Directory, "rollback_intent.json")
			if (rollback && tc.name != "rollback missing intent") || tc.name == "forward with rollback intent" {
				addRollbackIntent(t, tail, tc.stage)
				journalOK(t, exclusive(intentPath, []byte(tail.Records["rollback_intent.json"]), 0600))
			}
			if strings.HasPrefix(tc.name, "rollback floor ") {
				before, err := scanInterruptedJournal(c.j.data)
				journalOK(t, err)
				defer func() {
					after, err := scanInterruptedJournal(c.j.data)
					journalOK(t, err)
					if !reflect.DeepEqual(before, after) {
						t.Fatal("rollback floor review changed the journal or marker")
					}
				}()
			}
			if tc.name == "unissued" {
				c.rows = nil
			}
			p := c.f.e.Installed
			opt := upgradeFixtureOpt(t)
			releases := filepath.Join(opt.Name(), filepath.Base(releaseRoot), "releases")
			agentPath := func(digest string) string { return filepath.Join(releases, digest, "node-agent") }
			for name, body := range map[string]string{"installed": "old", "staged": "new"} {
				if tc.name == "missing "+name+" agent" {
					continue
				}
				agent := agentPath(hash([]byte(body)))
				upgradeFixtureReleaseDir(t, filepath.Dir(agent))
				if tc.name == "bad "+name+" digest" {
					body = "bad"
				}
				journalOK(t, exclusive(agent, []byte(body), 0555))
			}
			const preflight = configRoot + "/preflight.json"
			body, err := DeriveTeardownFile(p, preflight, []byte(c.f.initial.HelperPreflight))
			journalOK(t, err)
			helper := unitPath(helperUnitName)
			backups := map[string]upgradeBackupFile{
				helper:                 {body: p.HelperUnit, mode: 0644},
				unitPath(nodeUnitName): {body: p.NodeUnit, mode: 0644},
				preflight:              {body: string(body), mode: 0600},
			}
			live := maps.Clone(backups)
			want := make(map[string]bool)
			for path, file := range live {
				want[path] = tc.name == "after" || (tc.name != "before" && path == helper)
				if want[path] {
					file.body = strings.ReplaceAll(file.body, p.Agent.SHA256, c.f.b.TargetAgentSHA256)
					live[path] = file
				}
			}
			var files *upgradeFormFiles
			if name := strings.TrimPrefix(tc.name, "rollback "); strings.HasPrefix(name, "files ") {
				// Keep the names, ownership and modes intact even in the
				// damaged cases. Only the recorded contents should differ.
				switch name {
				case "files bad backup":
					backups[helper] = live[helper]
				case "files bad unit":
					live[helper] = upgradeBackupFile{body: live[helper].body + " ", mode: 0644}
				case "files bad preflight":
					live[preflight] = upgradeBackupFile{body: "{", mode: 0600}
				}
				files = pinnedUpgradeFormFixture(t, backups, live)
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			sampled := false
			var observe observeUpgradeForms = func(call context.Context) (map[string]upgradeBackupFile, map[string]upgradeBackupFile, error) {
				if sampled || call.Err() != nil || *c.reads != 4 {
					t.Fatal("expected one observation after witness checks")
				}
				sampled = true
				if files != nil {
					return files.observe(call)
				}
				switch tc.name {
				case "rollback replaced intent":
					journalOK(t, exclusive(intentPath+".new", []byte(tail.Records["rollback_intent.json"]), 0600))
					journalOK(t, os.Rename(intentPath+".new", intentPath))
				case "missing backup", "rollback missing backup":
					delete(backups, helper)
				case "read error":
					return backups, live, io.ErrUnexpectedEOF
				case "lock lost", "rollback lock lost":
					journalOK(t, unix.Flock(int(c.j.data.Fd()), unix.LOCK_UN))
				case "cancel":
					cancel()
				case "installed replaced", "staged replaced":
					body := "old"
					if tc.name == "staged replaced" {
						body = "new"
					}
					agent := agentPath(hash([]byte(body)))
					journalOK(t, exclusive(agent+".new", []byte(body), 0555))
					journalOK(t, os.Rename(agent+".new", agent))
				case "journal changed":
					path := filepath.Join(c.j.data.Name(), "service-upgrade", tail.Directory, "intent.json")
					journalOK(t, os.WriteFile(path+".new", []byte(tail.Records["intent.json"]), 0600))
					journalOK(t, os.Rename(path+".new", path))
				}
				return backups, live, nil
			}
			if tc.name == "no observer" {
				observe = nil
			}
			if tc.name == "no release pin" {
				opt = nil
			}
			var got map[string]bool
			historical := string(upgradeJSON(t, tail.Proof))
			if files != nil && rollback {
				var calls, groups int
				replace := func(dir *os.File, file upgradeBackupFile) {
					t.Helper()
					path := filepath.Join(dir.Name(), helperUnitName)
					journalOK(t, exclusive(path+".new", []byte(file.body), os.FileMode(file.mode)))
					journalOK(t, os.Rename(path+".new", path))
				}
				services := rollbackServices{
					units: func(call context.Context, installed Plan) (rollbackUnits, error) {
						calls++
						if installed.Digest != p.Digest || calls > 4 || call.Err() != nil || *c.reads != 4 {
							t.Fatal("unexpected service observation", calls)
						}
						sampled = true
						unit := rollbackUnits{bootID: tail.Proof.Generation.BootID, nodeChanged: 1, helperChanged: 2}
						if calls == 2 {
							switch tc.name {
							case "rollback files restart":
								unit.helperChanged++
							case "rollback files reboot":
								unit.bootID = hiBootB
							case "rollback files pending job":
								return rollbackUnits{}, ErrRecoveryRequired
							case "rollback files service lock lost":
								journalOK(t, unix.Flock(int(c.j.data.Fd()), unix.LOCK_UN))
							case "rollback files late replacement":
								replace(files.units, live[helper])
							}
						}
						// Disturb the third observation only after the two earlier
						// samples and the intervening journal and release checks.
						if calls == 3 {
							switch tc.name {
							case "rollback files final backup replacement":
								replace(files.backups, backups[helper])
							case "rollback files final live replacement":
								replace(files.units, live[helper])
							case "rollback files final intent replacement":
								journalOK(t, exclusive(intentPath+".new", []byte(tail.Records["rollback_intent.json"]), 0600))
								journalOK(t, os.Rename(intentPath+".new", intentPath))
							case "rollback files final staged replacement":
								agent := agentPath(hash([]byte("new")))
								journalOK(t, exclusive(agent+".new", []byte("new"), 0555))
								journalOK(t, os.Rename(agent+".new", agent))
							case "rollback files final reboot":
								unit.bootID = hiBootB
							case "rollback files final transition":
								unit.nodeChanged++
							case "rollback files final pending job":
								return rollbackUnits{}, ErrRecoveryRequired
							case "rollback files final lock lost":
								journalOK(t, unix.Flock(int(c.j.data.Fd()), unix.LOCK_UN))
							case "rollback files final cancel":
								cancel()
							}
						}
						if calls == 4 && tc.name == "rollback files after confirmation unit read error" {
							return unit, ErrRecoveryRequired
						}
						if calls == 4 && tc.name == "rollback files after confirmation transition" {
							unit.helperChanged++
						}
						return unit, nil
					},
					groups: func(device uint64, units rollbackUnits, managed bool) ([5]uint64, error) {
						groups++
						if device != tail.Proof.Generation.CgroupDevice || units.nodeControl != "" || units.helperControl != "" || units.forwardingControl != "" || managed || groups != calls {
							t.Fatal("unexpected group observation", groups, calls)
						}
						ids := [5]uint64{1, 2}
						if tc.name == "rollback files final group read error" && calls == 3 {
							return ids, ErrRecoveryRequired
						}
						if tc.name == "rollback files displaced group" && calls == 2 ||
							tc.name == "rollback files final displaced group" && calls == 3 {
							ids[1]++
						}
						// Disturb the review during the last group read,
						// after the unit observation has already succeeded.
						if calls == 4 {
							switch tc.name {
							case "rollback files after confirmation backup replacement":
								replace(files.backups, backups[helper])
							case "rollback files after confirmation live rewrite":
								path := filepath.Join(files.units.Name(), helperUnitName)
								journalOK(t, os.WriteFile(path, []byte(live[helper].body+"\n"), 0644))
							case "rollback files after confirmation preflight rewrite":
								path := filepath.Join(files.config.Name(), "preflight.json")
								journalOK(t, os.WriteFile(path, []byte(live[preflight].body+"\n"), 0600))
							case "rollback files after confirmation group read error":
								return ids, ErrRecoveryRequired
							case "rollback files after confirmation fifth group changed":
								// The fixture has no forwarding unit. A last-minute
								// claim in its absent slot must also invalidate the scan.
								ids[4] = 3
							case "rollback files after confirmation displaced group":
								ids[1]++
							case "rollback files after confirmation lock lost":
								journalOK(t, unix.Flock(int(c.j.data.Fd()), unix.LOCK_UN))
							case "rollback files after confirmation cancel":
								cancel()
							}
						}
						return ids, nil
					},
				}
				got, err = services.review(ctx, c.w, c.j.data, opt, c.s, c.prior, c.rows, tail.Reviewed, historical, *files)
				expected := 2
				if tc.success || strings.HasPrefix(tc.name, "rollback files after confirmation ") ||
					tc.name == "rollback files final intent replacement" || tc.name == "rollback files final staged replacement" {
					expected = 4
				} else if strings.HasPrefix(tc.name, "rollback files final ") {
					expected = 3
				}
				checkGroups := expected == 4 || tc.name == "rollback files final displaced group" || tc.name == "rollback files final group read error"
				expectedGroups := expected
				if tc.name == "rollback files after confirmation unit read error" {
					expectedGroups = 3
				}
				if calls != expected || checkGroups && groups != expectedGroups {
					t.Fatal("incomplete service comparison", calls, groups, err)
				}
			} else {
				review := c.w.reviewBackupFormsLocked
				if rollback {
					review = c.w.reviewRollbackFormsLocked
				}
				got, err = review(ctx, c.j.data, opt, c.s, c.prior, c.rows, tail.Reviewed, historical, observe)
			}
			if sampled != tc.sample {
				t.Fatalf("sampled=%v, error=%v", sampled, err)
			}
			if !tc.success {
				if err != ErrRecoveryRequired || got != nil {
					t.Fatalf("failed review returned %v, %v", got, err)
				}
				return
			}
			if err != nil || !maps.Equal(got, want) {
				t.Fatalf("got %v, %v want %v", got, err, want)
			}
			if used, err := c.s.readJournal(t.Context(), c.j.data); used != nil || err != ErrRecoveryRequired {
				t.Fatal("ordinary replay accepted interruption")
			}
		})
	}
}

func pinnedUpgradeFormFixture(t *testing.T, backups, live map[string]upgradeBackupFile) *upgradeFormFiles {
	t.Helper()
	return pinnedUpgradeFormDirectories(t, backups, live, t.TempDir)
}

func pinnedUpgradeFormDirectories(t *testing.T, backups, live map[string]upgradeBackupFile, directory func() string) *upgradeFormFiles {
	t.Helper()
	pin := func(mode os.FileMode) *os.File {
		t.Helper()
		dir := directory()
		journalOK(t, os.Chown(dir, 0, 0))
		journalOK(t, os.Chmod(dir, mode))
		f, err := os.Open(dir)
		journalOK(t, err)
		t.Cleanup(func() { journalOK(t, f.Close()) })
		return f
	}
	files := &upgradeFormFiles{backups: pin(0700), units: pin(0755), config: pin(0700), forwarding: false}
	write := func(dir *os.File, path string, file upgradeBackupFile) {
		t.Helper()
		name := filepath.Join(dir.Name(), filepath.Base(path))
		journalOK(t, exclusive(name, []byte(file.body), os.FileMode(file.mode)))
		journalOK(t, os.Chown(name, 0, 0))
	}
	for path, file := range backups {
		write(files.backups, path, file)
	}
	for path, file := range live {
		dir := files.units
		if filepath.Dir(path) == configRoot {
			dir = files.config
		}
		write(dir, path, file)
	}
	return files
}

func TestUpgradeFormReplacement(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture directories")
	}
	body := map[string]upgradeBackupFile{
		unitPath(nodeUnitName):         {body: "node", mode: 0644},
		unitPath(helperUnitName):       {body: "helper", mode: 0644},
		configRoot + "/preflight.json": {body: "{}", mode: 0600},
	}
	f := pinnedUpgradeFormFixture(t, body, body)
	for _, dir := range []*os.File{f.backups, f.units, f.config} {
		name := helperUnitName
		if dir == f.config {
			name = "preflight.json"
		}
		path := filepath.Join(dir.Name(), name)
		first, err := f.scan(t.Context())
		journalOK(t, err)
		file := body[unitPath(name)]
		if dir == f.config {
			file = body[configRoot+"/preflight.json"]
		}
		journalOK(t, exclusive(path+".new", []byte(file.body), os.FileMode(file.mode)))
		journalOK(t, os.Rename(path+".new", path))
		// Each scan is individually valid, but they describe different files.
		_, _, err = f.observe(t.Context())
		journalOK(t, err)
		if old, live, err := f.confirm(t.Context(), first); err != ErrRecoveryRequired || old != nil || live != nil {
			t.Fatal("accepted a replacement between observations")
		}
	}
}
