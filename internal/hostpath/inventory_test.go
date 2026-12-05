package hostpath

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// tables are the explicit category (a) and (b) allowlists and the reviewed
// category (c) exceptions; see inventoryTables. Every entry must match
// something (TestHostPathInventoryGuard fails on a stale entry).
var tables = inventoryTables{
	configTypes: map[string]string{
		"hostruntime.Profile":              "root helper profile from the root-owned helper config; validateProfile requires absolute clean paths",
		"nodeclient.Config":                "node agent configuration from the root-owned node config file",
		"installer.Config":                 "installer configuration supplied by the operator",
		"installer.Artifact":               "installer artifact paths and digests supplied by the operator",
		"serviceinstall.networkConfig":     "service-install network configuration from the root-owned config",
		"localhelper.Config":               "root helper configuration from the root-owned config file",
		"config.Config":                    "control-plane configuration from the root-owned config file",
		"soak.Config":                      "soak harness configuration supplied by the operator",
		"releasebuild.Options":             "release build options from the release operator's flags",
		"releasebuild.goEnv":               "go env output of the release build host",
		"releasebuild.novncProvenance":     "pinned noVNC provenance compiled into the release build",
		"cprecovery.BackupOptions":         "control-plane backup options from the operator's flags",
		"cprecovery.VerifiedBackup":        "backup directory chosen by the operator and verified before use",
		"cprecovery.ScheduleConfig":        "scheduled-backup configuration from a root- or job-owned file that is not group/world writable (readTrustedFile); validate requires every path to be clean and absolute",
		"hostruntime.RebootRecoveryPolicy": "reboot recovery policy from the root-owned helper config",
	},
	configFields:    map[string]string{},
	hostTypes:       map[string]string{},
	hostFields:      map[string]string{},
	hostFuncs:       map[string]string{},
	untrustedFields: map[string]string{},
	configPackages: map[string]string{
		"m3teardown":            "one-run lab teardown tool: compiled-in installation specs and its own root-owned manifest (LAB register)",
		"d03teardown":           "one-run lab teardown tool: compiled-in specs and its own root-owned manifest (LAB register)",
		"m3purge":               "one-run lab purge tool: compiled-in purge spec and its own root-owned plan (LAB register)",
		"m5purge":               "one-run lab purge tool: compiled-in purge spec and its own root-owned plan; fd-relative O_NOFOLLOW removal (LAB register)",
		"hostpath/hostpathtest": "SEC-16/SEC-65 test harness, imported only by _test.go files: every root is a layout the test builds in a fresh t.TempDir(), or, for a root run whose TMPDIR has an unprotected ancestor, in a fresh private directory under the home directory",
	},
	reviewedValidators: map[string]string{
		"release.validPath":      "relative release path: 1-100 bytes of [A-Za-z0-9._+-/], no leading '/', every component non-empty and not '.' or '..'",
		"hostruntime.rebootPath": "clean path (path.Clean(s) == s), valid UTF-8, no NUL, backslash or control character; a relative path is not '.', '..' or '../'-prefixed",
	},
	reviewedFields: map[string]string{
		"hostruntime.poolClaim.Namespace":         "validPoolIdentity: namespace is exactly \"ac-persistent-\"+id or \"ac-qualification-\"+id with id matching operationPattern",
		"hostruntime.ExportStatus.State":          "every assignment is a constant (preparing, prepared, closing, released); readExports refuses other file names",
		"hostruntime.resumeRetirementObject.Name": "plan objects are compared whole-struct with the helper's own readdir inventory (sameRetirementObjects) and opened with Fstatat(AT_SYMLINK_NOFOLLOW) below the held root",
		"nodeclient.checkpointState.Phase":        "checkpointState.valid accepts only its constant phase set (switch default false); saveCheckpoint calls valid first",
		"createkill.Dir.Names":                    "readdir names from createkill.RootFS.List; decideNode passes only the id left after stripping .command.json or .receipt.json, refuses it unless hostpath.ID holds, and opens with openat2 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS",
		"cprecovery.ScheduleStatus.Backup":        "the only assignment is \"cp-\" + StartedAt.Format(\"20060102T150405Z\") in ScheduleRun.Run: one fixed-form name component matching entryName",
	},
	reviewedSites: map[string]reviewedSite{
		"releasebuild.readLicenseFiles|path/filepath.Join": {"release build tool: module directory under the build host's GOMODCACHE named from the repository's own go.mod (escapeModule)",
			[]string{"?:unresolved:call (*strings.Builder).String"}},
		"releasebuild.moduleComponent|path/filepath.Join": {"release build tool: GOMODCACHE path for a module of the repository's own go.mod, escaped by escapeModule; the directory's h1 sum must match go.sum",
			[]string{"?:unresolved:call (*strings.Builder).String"}},
		"releasebuild.vendoredComponents|path/filepath.Join": {"release build tool: names are keys of the repository's own internal/httpapi/vendor/manifest.json, and each must be a file listFiles found in that directory (present[name]) before the join; the content must match the manifest's SHA-256",
			[]string{"c:outparam:address of manifest taken in releasebuild.vendoredComponents[UNVALIDATED]"}},
		"hostruntime.fleetRetiredRoutePath|path/filepath.Join": {"no product caller (fleet route retention tests only); the product reader retiredRoute checks owner and id with operationPattern before its own join",
			[]string{"c:entry:parameter fleetDir of hostruntime.fleetRetiredRoutePath[UNVALIDATED]", "c:entry:parameter id of hostruntime.fleetRetiredRoutePath[UNVALIDATED]", "c:entry:parameter owner of hostruntime.fleetRetiredRoutePath[UNVALIDATED]"}},
		"hostruntime.poolDirectory|path/filepath.Join": {"The two M5 r4 abandon verifiers are function values (serviceinstall poolExemption.verify, forwarding_runtime_linux.go:263 and :278), so the analyzer treats their workspace as an entry parameter. They run only at forwarding_runtime_linux.go:296, with the workspace of the root-owned helper profile (hostruntime.Profile from LoadProfileForInspection, :129 and :144) after rootPath(workspace, true) (:282: absolute, clean, every ancestor root-owned, no symlink, not group or other writable), and at :411, only when filepath.Dir(path) equals that workspace. Each only reads, through readPool (network_pool_staged_abandon_linux.go:70, network_pool_restore_linux.go:377); poolDirectory itself Lstats the workspace and refuses unless it is a directory with mode 0700 owned by this user (network_pool_linux.go:192), then joins the constant \"persistent-network\"",
			[]string{"c:entry:parameter workspace of hostruntime.VerifyReleasedPersistentNetworkHistoryExceptStaged[UNVALIDATED]", "c:entry:parameter workspace of hostruntime.VerifyReleasedPersistentNetworkHistoryExcept[UNVALIDATED]"}},
		"hostruntime.readPoolRecordBytes|path/filepath.Join": {"The two M5 r4 abandon verifiers are function values (serviceinstall poolExemption.verify, forwarding_runtime_linux.go:263 and :278), so the analyzer treats their workspace as an entry parameter. They run only at forwarding_runtime_linux.go:296, with the workspace of the root-owned helper profile (hostruntime.Profile from LoadProfileForInspection, :129 and :144) after rootPath(workspace, true) (:282: absolute, clean, every ancestor root-owned, no symlink, not group or other writable), and at :411, only when filepath.Dir(path) equals that workspace. Each only reads, through readPool (network_pool_staged_abandon_linux.go:70, network_pool_restore_linux.go:377) to poolDirectory(workspace, false) (network_pool_linux.go:291); name is one entry of that pool directory, kept only with a pool record suffix and an id matching operationPattern before the join, and only read",
			[]string{"c:entry:parameter workspace of hostruntime.VerifyReleasedPersistentNetworkHistoryExceptStaged[UNVALIDATED]", "c:entry:parameter workspace of hostruntime.VerifyReleasedPersistentNetworkHistoryExcept[UNVALIDATED]"}},
		"hostruntime.writePool|path/filepath.Join": {"The two M5 r4 abandon verifiers are function values (serviceinstall poolExemption.verify, forwarding_runtime_linux.go:263 and :278), so the analyzer treats their workspace as an entry parameter. They run only at forwarding_runtime_linux.go:296, with the workspace of the root-owned helper profile (hostruntime.Profile from LoadProfileForInspection, :129 and :144) after rootPath(workspace, true) (:282: absolute, clean, every ancestor root-owned, no symlink, not group or other writable), and at :411, only when filepath.Dir(path) equals that workspace. Each only reads, through readPool (network_pool_staged_abandon_linux.go:70, network_pool_restore_linux.go:377). They never call writePool: the leaves reach it only because the analysis merges every poolDirectory caller (context-insensitive); every other workspace origin of writePool already passes the guard (only these two leaves are reported), and its name is the claim id plus a constant suffix",
			[]string{"c:entry:parameter workspace of hostruntime.VerifyReleasedPersistentNetworkHistoryExceptStaged[UNVALIDATED]", "c:entry:parameter workspace of hostruntime.VerifyReleasedPersistentNetworkHistoryExcept[UNVALIDATED]"}},
		"hostruntime.writeExclusive|path/filepath.Join": {"The two M5 r4 abandon verifiers are function values (serviceinstall poolExemption.verify, forwarding_runtime_linux.go:263 and :278), so the analyzer treats their workspace as an entry parameter. They run only at forwarding_runtime_linux.go:296, with the workspace of the root-owned helper profile (hostruntime.Profile from LoadProfileForInspection, :129 and :144) after rootPath(workspace, true) (:282: absolute, clean, every ancestor root-owned, no symlink, not group or other writable), and at :411, only when filepath.Dir(path) equals that workspace. Each only reads, through readPool (network_pool_staged_abandon_linux.go:70, network_pool_restore_linux.go:377). They never call writeExclusive: the leaves reach it only through writePool (network_pool_linux.go:429), by the same context-insensitive merge of poolDirectory's callers; its name there is a pool claim id plus a constant suffix",
			[]string{"c:entry:parameter workspace of hostruntime.VerifyReleasedPersistentNetworkHistoryExceptStaged[UNVALIDATED]", "c:entry:parameter workspace of hostruntime.VerifyReleasedPersistentNetworkHistoryExcept[UNVALIDATED]"}},
		"cmd/android-acceptance.run|path/filepath.Join": {"cmd/android-acceptance (M6 lab acceptance driver, outside the M5 teardown closure): name is \"screenshots/\"+label+\".png\" (internal/androidacceptance/driver.go:288, joined under --out at main.go:340); the only non-constant part of a label is App.Name (internal/androidacceptance/m604.go:186, :197, :253; every other label part is a constant), copied from AppConfig.Name (main.go:108) and refused unless it matches ^[a-z0-9][a-z0-9-]{0,31}$ (appName, m604.go:41, checked at :75) by M604.Validate in loadM604 (main.go:110) and again in Driver.Run before any step (driver.go:415): no '/', no '..', so the join stays one file below --out/screenshots",
			[]string{"c:field:cmd/android-acceptance.AppConfig.Name[UNVALIDATED]"}},
		"soak.netns|path/filepath.Join": {"soak harness inventory, read only: proc is CollectInventory's root (the operator's --root, \"/\" on a node) joined with the constant \"proc\" through the at closure (the dynamic call); d.Name() are that directory's own entries, kept only when all decimal digits, and the rest is the constants \"ns\" and \"net\", only Readlink'ed",
			[]string{"?:unresolved:dynamic call at"}},
		"soak.loadRun|path/filepath.Join": {"soak harness operator tool: dir is a recorded run directory from the operator's own repeatable --run flag (cmd/soak-harness combine, a flag.Var slice since #860, which the analyzer sees as an address-taken outparam, not a flag string); joined only with the constant RunFile; only read",
			[]string{"c:outparam:address of runs taken in cmd/soak-harness.run[UNVALIDATED]"}},
		"soak.ReadStreams|path/filepath.Join": {"soak harness operator tool: dir is a recorded run directory from the operator's own repeatable --run flag (cmd/soak-harness, a flag.Var slice since #860, which the analyzer sees as an address-taken outparam, not a flag string); joined only with the constant StreamsFile (#846); only read",
			[]string{"c:outparam:address of runs taken in cmd/soak-harness.run[UNVALIDATED]"}},
		"soak.taps|path/filepath.Join": {"soak harness inventory, read only: dir is CollectInventory's root (the operator's --root, \"/\" on a node) joined with the constant \"sys/class/net\" through the at closure (the dynamic call); d.Name() are that sysfs directory's own entries and the leaf is the constant \"tun_flags\", only Stat'ed",
			[]string{"?:unresolved:dynamic call at"}},
		"soak.blockDevices|path/filepath.Join": {"soak harness inventory, read only: dir is CollectInventory's root (the operator's --root, \"/\" on a node) joined with the constant \"sys/block\" through the at closure (the dynamic call); d.Name() are that sysfs directory's own entries and attr is one of the constants \"loop/backing_file\" and \"dm/name\", only read",
			[]string{"?:unresolved:dynamic call at"}},
		"soak.readInventories|path/filepath.Join": {"soak harness operator tool: dir is a recorded run directory from the operator's own repeatable --run flag (cmd/soak-harness, a flag.Var slice since #860, which the analyzer sees as an address-taken outparam, not a flag string); joined only with the constant InventoryDir and a name from that directory's own readdir (one component, kept only with a nodeName prefix and the InventoryBaseline or InventoryFinal suffix); only read",
			[]string{"c:outparam:address of runs taken in cmd/soak-harness.run[UNVALIDATED]"}},
		"soak.ReadSamples|path/filepath.Join": {"soak harness operator tool: dir is a recorded run directory from the operator's own repeatable --run flag (cmd/soak-harness, a flag.Var slice since #860, which the analyzer sees as an address-taken outparam, not a flag string); joined only with the constant SamplesFile; only read",
			[]string{"c:outparam:address of runs taken in cmd/soak-harness.run[UNVALIDATED]"}},
		"soak.ReadEvents|path/filepath.Join": {"soak harness operator tool: dir is a recorded run directory from the operator's own repeatable --run flag (cmd/soak-harness, a flag.Var slice since #860, which the analyzer sees as an address-taken outparam, not a flag string); joined only with the constant EventsFile; only read",
			[]string{"c:outparam:address of runs taken in cmd/soak-harness.run[UNVALIDATED]"}},
		"soak.BuildReport|path/filepath.Join": {"soak harness operator tool: dir is a recorded run directory from the operator's own repeatable --run flag (cmd/soak-harness, a flag.Var slice since #860, which the analyzer sees as an address-taken outparam, not a flag string); joined only with the constant RunFile; only read",
			[]string{"c:outparam:address of runs taken in cmd/soak-harness.run[UNVALIDATED]"}},
		"soak.WriteReport|path/filepath.Join": {"soak harness operator tool: dir is a recorded run directory from the operator's own repeatable --run flag (cmd/soak-harness, a flag.Var slice since #860, which the analyzer sees as an address-taken outparam, not a flag string); joined only with the constants ReportJSON and ReportMD, the report files the harness writes into the operator's run directory",
			[]string{"c:outparam:address of runs taken in cmd/soak-harness.run[UNVALIDATED]"}},
		"cprecovery.guardOutputParent|path/filepath.Join": {"no product caller of ExportKeys since OPS-05 K6 (tests only; control-plane-recovery export-keys calls ExportKeysWithIdentity with its operator flags). Both joins append the constant \".git\" to an ancestor of a path guardOutputParent has already required to be clean and absolute (filepath.Dir of it, or of its EvalSymlinks result) and only Lstat it as a Git work tree probe; nothing is opened or created at the joined path",
			[]string{"c:entry:parameter output of cprecovery.ExportKeys[UNVALIDATED]"}},
	},
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func formatInventory(sites []joinSite) string {
	var b strings.Builder
	counts := map[category]int{}
	for _, s := range sites {
		counts[s.Category()]++
	}
	fmt.Fprintf(&b, "# sites=%d a=%d b=%d c=%d unresolved=%d\n", len(sites), counts[catA], counts[catB], counts[catC], counts[catU])
	for _, s := range sites {
		var ls []string
		for _, l := range s.Leaves {
			if l.Trail != "" && (l.Cat == catU || l.Cat == catC && !l.Validated) {
				ls = append(ls, l.String()+"@"+l.Trail)
			} else {
				ls = append(ls, l.String())
			}
		}
		sort.Strings(ls)
		fmt.Fprintf(&b, "%s:%d\t%s\t%s\t%s(%s)\t%s\n", s.Rel, s.Pos.Line, s.Category(), s.Func, s.Call, strings.Join(s.Args, ", "), strings.Join(ls, " | "))
	}
	return b.String()
}

func TestHostPathInventoryDump(t *testing.T) {
	out := os.Getenv("HOSTPATH_INVENTORY")
	if out == "" {
		t.Skip("set HOSTPATH_INVENTORY=<file> to write the inventory")
	}
	a, err := loadAnalysis(repoRoot(t), tables)
	if err != nil {
		t.Fatal(err)
	}
	text := formatInventory(a.joinSites()) + "# path text built without Join that reaches a filesystem call\n" + formatInventory(a.concatSites())
	if err := os.WriteFile(out, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestHostPathInventoryGuard is the SEC-16 source guard: every
// path/filepath.Join and path.Join argument in internal/ and cmd/ (GOOS=linux),
// and every path argument of a filesystem call built with + or fmt.Sprintf
// around "/", must trace to category (a) or (b), or to a category (c) value
// that an accepted validator checks. A new join of a record field, entry parameter or
// file-derived value that no validator covers fails here.
func TestHostPathInventoryGuard(t *testing.T) {
	a, err := loadAnalysis(repoRoot(t), tables)
	if err != nil {
		t.Fatal(err)
	}
	sites := a.joinSites()
	if len(sites) < 800 {
		t.Fatalf("found %d join sites; the loader lost packages", len(sites))
	}
	// Path text built with + or fmt.Sprintf around "/" that reaches a
	// filesystem call is held to the same rule (#655 review).
	concat := a.concatSites()
	if len(concat) < 40 {
		t.Fatalf("found %d concatenated filesystem paths; the sink table lost calls", len(concat))
	}
	sites = append(sites, concat...)
	for _, p := range guardProblems(a, tables, sites) {
		t.Error(p)
	}
}

// guardProblems applies the guard to sites: every unvalidated (c) or
// unresolved leaf outside a reviewed site, a reviewed site whose leaves
// changed, a table entry without a reason and a stale table entry.
func guardProblems(a *analysis, tables inventoryTables, sites []joinSite) []string {
	var out []string
	for _, s := range sites {
		var leaves, plain []string
		for _, l := range s.Leaves {
			if l.Cat == catU || l.Cat == catC && !l.Validated {
				leaves = append(leaves, l.String()+"@"+l.Trail)
				plain = append(plain, l.String())
			}
		}
		if len(leaves) == 0 {
			continue
		}
		key := s.Func + "|" + s.Call
		if r, ok := tables.reviewedSites[key]; ok {
			a.used["reviewedSites "+key] = true
			want := append([]string(nil), r.leaves...)
			sort.Strings(want)
			sort.Strings(plain)
			if strings.Join(want, "\n") != strings.Join(plain, "\n") {
				out = append(out, fmt.Sprintf("reviewed site %s changed: leaves %q, reviewed %q", key, plain, want))
			}
			continue
		}
		out = append(out, fmt.Sprintf("unvalidated host path component: %s:%d %s %s(%s): %s", s.Rel, s.Pos.Line, s.Func, s.Call, strings.Join(s.Args, ", "), strings.Join(leaves, " | ")))
	}
	reviewed := map[string]string{}
	for k, r := range tables.reviewedSites {
		reviewed[k] = r.why
	}
	for name, m := range map[string]map[string]string{
		"configTypes": tables.configTypes, "configFields": tables.configFields, "hostTypes": tables.hostTypes,
		"hostFields": tables.hostFields, "hostFuncs": tables.hostFuncs, "untrustedFields": tables.untrustedFields,
		"configPackages": tables.configPackages, "reviewedValidators": tables.reviewedValidators,
		"reviewedFields": tables.reviewedFields, "reviewedSites": reviewed,
	} {
		for k, why := range m {
			if strings.TrimSpace(why) == "" {
				out = append(out, fmt.Sprintf("%s entry %q has no reason", name, k))
			}
			if !a.used[name+" "+k] {
				out = append(out, fmt.Sprintf("stale %s entry %q: it matches no join site", name, k))
			}
		}
	}
	sort.Strings(out)
	return out
}

// TestHostPathGuardFlagsFixture shows the guard refuses what it must: an
// unvalidated record field, a field checked only by a regexp that admits '/'
// or "..", an unvalidated entry parameter, a link target, a field passed
// through a helper and a field assigned to a helper's parameter after the
// call; and accepts validated fields, equality to a validated field, a
// checked parameter, readdir names and constants. The #655 review cases add
// values that cross a channel, an address-taken variable or field, a struct
// conversion, an untagged decoded field, a method value, a callback, a
// generic helper, a closure, a written package variable, an inverted,
// discarded or wrong-polarity verdict, a prefix or split validation, and
// paths built with + or fmt.Sprintf; and accept checked error, variable,
// switch and submatch verdicts, a validated decoded variable, a constant
// callback and a validated concatenation.
func TestHostPathGuardFlagsFixture(t *testing.T) {
	root := filepath.Join(repoRoot(t), "internal", "hostpath", "testdata", "guardfixture")
	// The table checks themselves: a stale entry, an entry without a reason
	// and a reviewed site whose leaves differ from the reviewed ones must be
	// reported (#655 review).
	fixtureTables := inventoryTables{
		configTypes:    map[string]string{"hostpath/testdata/guardfixture.Config": "fixture configuration"},
		reviewedFields: map[string]string{"hostpath/testdata/guardfixture.Command.Gone": "stale on purpose", "hostpath/testdata/guardfixture.Command.Unused": " "},
		reviewedSites: map[string]reviewedSite{"hostpath/testdata/guardfixture.BadLinkTarget|path/filepath.Join": {"pinned to a different leaf on purpose",
			[]string{"c:readlink:os.Readlink[UNVALIDATED]", "c:entry:parameter x of nothing[UNVALIDATED]"}}},
	}
	a, err := loadAnalysis(root, fixtureTables, "./...")
	if err != nil {
		t.Fatal(err)
	}
	flagged := map[string]bool{}
	all := map[string]bool{}
	for _, s := range append(a.joinSites(), a.concatSites()...) {
		name := s.Func[strings.LastIndex(s.Func, ".")+1:]
		all[name] = true
		for _, l := range s.Leaves {
			if l.Cat == catU || l.Cat == catC && !l.Validated {
				flagged[name] = true
			}
		}
	}
	for name := range all {
		bad := strings.HasPrefix(name, "Bad") || strings.HasPrefix(name, "bad")
		if bad != flagged[name] {
			t.Errorf("%s: flagged=%v, want %v", name, flagged[name], bad)
		}
	}
	var tableProblems []string
	for _, p := range guardProblems(a, fixtureTables, append(a.joinSites(), a.concatSites()...)) {
		if !strings.HasPrefix(p, "unvalidated host path component: ") {
			tableProblems = append(tableProblems, p)
		}
	}
	wantProblems := []string{
		`reviewed site hostpath/testdata/guardfixture.BadLinkTarget|path/filepath.Join changed: leaves ["c:readlink:os.Readlink[UNVALIDATED]"], reviewed ["c:entry:parameter x of nothing[UNVALIDATED]" "c:readlink:os.Readlink[UNVALIDATED]"]`,
		`reviewedFields entry "hostpath/testdata/guardfixture.Command.Unused" has no reason`,
		`stale reviewedFields entry "hostpath/testdata/guardfixture.Command.Gone": it matches no join site`,
		`stale reviewedFields entry "hostpath/testdata/guardfixture.Command.Unused": it matches no join site`,
	}
	if strings.Join(tableProblems, "\n") != strings.Join(wantProblems, "\n") {
		t.Errorf("table problems:\n%s\nwant:\n%s", strings.Join(tableProblems, "\n"), strings.Join(wantProblems, "\n"))
	}
	if len(all) != 44 {
		t.Errorf("fixture join functions = %d, want 44: %v", len(all), all)
	}
}
