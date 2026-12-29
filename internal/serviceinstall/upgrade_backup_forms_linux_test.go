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

func TestObservationForms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture directories")
	}
	for _, name := range []string{
		"stable", "forwarding", "nil_data", "bad_plan", "missing_parent", "missing_backup",
		"parent_mode", "backup_mode", "parent_link", "backup_link", "wrong_root", "closed_data",
	} {
		t.Run(name, func(t *testing.T) {
			body := map[string]upgradeBackupFile{
				unitPath(nodeUnitName):         {body: "node", mode: 0644},
				unitPath(helperUnitName):       {body: "helper", mode: 0644},
				configRoot + "/preflight.json": {body: "{}", mode: 0600},
			}
			forwarding := name == "forwarding"
			if forwarding {
				body[unitPath(networkUnitName)] = upgradeBackupFile{body: "forward", mode: 0644}
			}
			files := pinnedUpgradeFormFixture(t, nil, body)
			roots := observationRoots{opt: files.backups, units: files.units, config: files.config}
			data, err := os.Open(t.TempDir())
			journalOK(t, err)
			defer data.Close()
			reviewed := hash([]byte("reviewed"))
			parent := filepath.Join(data.Name(), upgradeBackupRootName)
			dir := filepath.Join(parent, reviewed)
			journalOK(t, os.MkdirAll(dir, 0700))
			for path, file := range body {
				journalOK(t, exclusive(filepath.Join(dir, filepath.Base(path)), []byte(file.body), os.FileMode(file.mode)))
			}
			switch name {
			case "nil_data":
				data = nil
			case "bad_plan":
				reviewed = "./" + reviewed
			case "missing_parent":
				journalOK(t, os.Rename(parent, parent+".old"))
			case "missing_backup":
				reviewed = hash([]byte("other"))
			case "parent_mode":
				journalOK(t, os.Chmod(parent, 0755))
			case "backup_mode":
				journalOK(t, os.Chmod(dir, 0755))
			case "parent_link", "backup_link":
				path := parent
				if name == "backup_link" {
					path = dir
				}
				journalOK(t, os.Rename(path, path+".old"))
				journalOK(t, os.Symlink(path+".old", path))
			case "wrong_root":
				if roots.intact() || (observationRoots{}).intact() {
					t.Fatal("accepted unbound installed directories")
				}
				return
			case "closed_data":
				journalOK(t, data.Close())
			}
			got, err := roots.openForms(data, reviewed, forwarding)
			if got.backups != nil {
				defer got.backups.Close()
			}
			if name != "stable" && !forwarding {
				if err != ErrRecoveryRequired || got != (upgradeFormFiles{}) {
					t.Fatal("unsafe backup handoff", got, err)
				}
				return
			}
			if err != nil || got.backups == nil || got.backups.Name() != dir || got.units != files.units || got.config != files.config || got.forwarding != forwarding {
				t.Fatal("incorrect backup selection", got, err)
			}
			backup, live, err := got.observe(t.Context())
			if err != nil || !maps.Equal(backup, body) || !maps.Equal(live, body) {
				t.Fatal("incorrect file inventory", err)
			}
		})
	}
}

func TestObservedRollbackFiles(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture directories")
	}
	for _, name := range []string{
		"restored", "target", "backup", "restored_unit", "original_unit", "wrong_digest",
		"forward", "mixed_swap", "missing_swapped", "missing_original", "wrong_preflight",
		"partial_swap", "wrong_candidate", "candidate_unit", "candidate_preflight", "late_candidate",
		"forwarding", "forwarding_unit", "unit_directory", "config_directory", "before_dispatch",
	} {
		t.Run(name, func(t *testing.T) {
			c := newConfiguredLockedCatalogFixture(t, "initial", func(f *upgradeFixture) {
				if name == "forwarding" || name == "forwarding_unit" {
					p := &f.e.Installed
					p.Config.ManagedIPv4Forwarding = true
					p.Forwarding = &ForwardingPlan{Before: forwardingFixture(), Unit: networkUnit(*p)}
					p.Forwarding.Before.BootID = f.e.Host.BootID
				}
			})
			last := "helper_started"
			switch name {
			case "mixed_swap", "missing_swapped":
				last = "swap_intent"
			case "forward", "late_candidate", "forwarding", "forwarding_unit":
				last = "helper_verified"
			}
			tail := writeInterruptedPrefix(t, c, last)
			journal, err := scanUpgradeRecords(c.j.data)
			journalOK(t, err)
			p := c.f.e.Installed
			const preflight = configRoot + "/preflight.json"
			raw, err := DeriveTeardownFile(p, preflight, []byte(c.s.Initial.HelperPreflight))
			journalOK(t, err)
			body := map[string]upgradeBackupFile{
				unitPath(nodeUnitName):   {body: p.NodeUnit, mode: 0644},
				unitPath(helperUnitName): {body: p.HelperUnit, mode: 0644},
				preflight:                {body: string(raw), mode: 0600},
			}
			if p.Forwarding != nil {
				body[unitPath(networkUnitName)] = upgradeBackupFile{body: p.Forwarding.Unit, mode: 0644}
			}
			candidate := maps.Clone(body)
			for path, file := range candidate {
				file.body = strings.ReplaceAll(file.body, p.Agent.SHA256, c.f.b.TargetAgentSHA256)
				candidate[path] = file
			}
			files := pinnedUpgradeFormFixture(t, nil, body)
			roots := observationRoots{upgradeFixtureOpt(t), files.units, files.config}
			fixtureInstalledAgent(t, roots.opt, c.f)
			target := filepath.Join(roots.opt.Name(), filepath.Base(releaseRoot), "releases", hash([]byte("new")), "node-agent")
			backup := filepath.Join(c.j.data.Name(), upgradeBackupRootName, tail.Reviewed)
			journalOK(t, os.MkdirAll(backup, 0700))
			for path, file := range body {
				journalOK(t, exclusive(filepath.Join(backup, filepath.Base(path)), []byte(file.body), os.FileMode(file.mode)))
			}
			unit := filepath.Join(files.units.Name(), helperUnitName)
			rewrite := func(path, text string, mode os.FileMode) {
				journalOK(t, exclusive(path+".new", []byte(text), mode))
				journalOK(t, os.Rename(path+".new", path))
			}
			replace := func(path string, file upgradeBackupFile) {
				dir := files.units.Name()
				if path == preflight {
					dir = files.config.Name()
				}
				rewrite(filepath.Join(dir, filepath.Base(path)), file.body, os.FileMode(file.mode))
			}
			o := stageObserver{roots: &roots, state: restoredObserverState{data: c.j.data}, reviewed: tail.Reviewed, evidence: c.f.e, initial: c.s.Initial}
			stages := []string{"plan", "intent", "staged", "admission_closed", "helper_quiescent", "helper_stopped", "swap_intent"}
			if name != "mixed_swap" {
				stages = append(stages, "swapped", "candidate", "helper_started")
			}
			if last == "helper_verified" {
				stages = append(stages, "helper_verified")
			} else {
				stages = append(stages, "rollback_intent", "boundary", "release", "capture")
			}
			for _, stage := range stages {
				refuse := false
				switch stage {
				case "intent":
					if name == "original_unit" {
						rewrite(unit, p.HelperUnit, 0644)
						refuse = true
					}
				case "staged":
					upgradeFixtureReleaseDir(t, filepath.Dir(target))
					value := "new"
					if name == "wrong_digest" {
						value = "bad"
						refuse = true
					}
					journalOK(t, exclusive(target, []byte(value), 0555))
				case "swapped":
					for path, file := range candidate {
						if name == "partial_swap" && path == preflight {
							refuse = true
							continue
						}
						replace(path, file)
					}
					switch name {
					case "missing_swapped":
						refuse = true
					case "missing_original":
						o.initial.Plan = ""
						refuse = true
					case "wrong_preflight":
						o.initial.HelperPreflight += " "
						refuse = true
					case "wrong_candidate":
						rewrite(unit, "replacement", 0644)
						refuse = true
					}
				case "candidate":
					if name == "before_dispatch" {
						replace(unitPath(helperUnitName), candidate[unitPath(helperUnitName)])
						refuse = true
					}
				case "helper_started":
					switch name {
					case "candidate_unit":
						replace(unitPath(helperUnitName), candidate[unitPath(helperUnitName)])
						refuse = true
					case "forwarding_unit":
						replace(unitPath(networkUnitName), candidate[unitPath(networkUnitName)])
						refuse = true
					case "unit_directory", "config_directory":
						dir := files.units.Name()
						if name == "config_directory" {
							dir = files.config.Name()
						}
						journalOK(t, exclusive(filepath.Join(dir, "unrelated"), []byte("changed"), 0600))
						refuse = true
					}
				case "helper_verified":
					if name == "late_candidate" {
						replace(unitPath(nodeUnitName), candidate[unitPath(nodeUnitName)])
						refuse = true
					}
				case "rollback_intent":
					switch name {
					case "mixed_swap":
						replace(unitPath(helperUnitName), candidate[unitPath(helperUnitName)])
					case "backup":
						rewrite(filepath.Join(backup, helperUnitName), p.HelperUnit, 0644)
						refuse = true
					case "candidate_preflight":
						replace(preflight, candidate[preflight])
						refuse = true
					}
				case "boundary":
					for path, file := range body {
						replace(path, file)
					}
				case "release":
					if name == "target" {
						rewrite(target, "new", 0555)
						refuse = true
					}
				case "capture":
					if name == "restored_unit" {
						rewrite(unit, p.HelperUnit, 0644)
						refuse = true
					}
				}
				if o.scanFiles(t.Context(), stage, journal) == refuse {
					t.Fatal("unexpected file review", stage)
				}
				if refuse {
					return
				}
			}
		})
	}
}

func TestObservationReleases(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root-owned fixture directories")
	}
	for _, name := range []string{
		"stable", "metadata", "nil_journal", "empty", "short_tail", "wrong_tail", "missing_staged",
		"wrong_plan", "missing_old", "missing_target", "bad_old", "bad_target", "canceled",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			c := newLockedCatalogFixture(t, "initial")
			tail := writeInterruptedPrefix(t, c, "swap_intent")
			journal, err := scanUpgradeRecords(c.j.data)
			journalOK(t, err)
			roots := observationRoots{opt: upgradeFixtureOpt(t)}
			releases := filepath.Join(roots.opt.Name(), filepath.Base(releaseRoot), "releases")
			for role, body := range map[string]string{"old": "old", "target": "new"} {
				if name == "missing_"+role {
					continue
				}
				dir := filepath.Join(releases, hash([]byte(body)))
				upgradeFixtureReleaseDir(t, dir)
				if name == "bad_"+role {
					body = "bad"
				}
				journalOK(t, exclusive(filepath.Join(dir, "node-agent"), []byte(body), 0555))
			}
			switch name {
			case "nil_journal":
				journal = nil
			case "empty":
				journal.attempts = nil
			case "short_tail", "wrong_tail":
				dir := "0001-" + hash([]byte("other"))
				if name == "short_tail" {
					dir = "x"
				}
				journal.records[dir] = tail.Records
				journal.attempts = append(journal.attempts, dir)
			case "missing_staged":
				delete(journal.records[tail.Directory], "staged.json")
			case "wrong_plan":
				journal.records[tail.Directory]["plan.json"] += " "
			case "canceled":
				cancel()
			}
			got, err := roots.scanRelease(ctx, c.f.e.Installed.Agent.SHA256, tail.Reviewed, journal, name != "metadata")
			if name == "stable" || name == "metadata" {
				if err != nil || !got.targetPresent || got.installed[1].Ino == 0 || got.target[1].Ino == 0 || got.installed == got.target {
					t.Fatal("incomplete release scan", got, err)
				}
			} else if err != ErrRecoveryRequired || got != (interruptedReleaseStamps{}) {
				t.Fatal("unsafe release handoff", got, err)
			}
		})
	}
}
