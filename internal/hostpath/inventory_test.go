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
		"hostruntime.RebootRecoveryPolicy": "reboot recovery policy from the root-owned helper config",
	},
	configFields:    map[string]string{},
	hostTypes:       map[string]string{},
	hostFields:      map[string]string{},
	hostFuncs:       map[string]string{},
	untrustedFields: map[string]string{},
	configPackages: map[string]string{
		"m3teardown":  "one-run lab teardown tool: compiled-in installation specs and its own root-owned manifest (LAB register)",
		"d03teardown": "one-run lab teardown tool: compiled-in specs and its own root-owned manifest (LAB register)",
		"m3purge":     "one-run lab purge tool: compiled-in purge spec and its own root-owned plan (LAB register)",
		"m5purge":     "one-run lab purge tool: compiled-in purge spec and its own root-owned plan; fd-relative O_NOFOLLOW removal (LAB register)",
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
	},
	reviewedSites: map[string]reviewedSite{
		"hostpath.Join|path/filepath.Join": {"the central validator itself: root and every component are checked before the join",
			[]string{"c:entry:parameter components of hostpath.Join[UNVALIDATED]", "c:entry:parameter root of hostpath.Join[UNVALIDATED]"}},
		"releasebuild.readLicenseFiles|path/filepath.Join": {"release build tool: module directory under the build host's GOMODCACHE named from the repository's own go.mod (escapeModule)",
			[]string{"?:unresolved:call (*strings.Builder).String"}},
		"releasebuild.moduleComponent|path/filepath.Join": {"release build tool: GOMODCACHE path for a module of the repository's own go.mod, escaped by escapeModule; the directory's h1 sum must match go.sum",
			[]string{"?:unresolved:call (*strings.Builder).String"}},
		"hostruntime.fleetRetiredRoutePath|path/filepath.Join": {"no product caller (fleet route retention tests only); the product reader retiredRoute checks owner and id with operationPattern before its own join",
			[]string{"c:entry:parameter fleetDir of hostruntime.fleetRetiredRoutePath[UNVALIDATED]", "c:entry:parameter id of hostruntime.fleetRetiredRoutePath[UNVALIDATED]", "c:entry:parameter owner of hostruntime.fleetRetiredRoutePath[UNVALIDATED]"}},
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
	if err := os.WriteFile(out, []byte(formatInventory(a.joinSites())), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestHostPathInventoryGuard is the SEC-16 source guard: every
// path/filepath.Join and path.Join argument in internal/ and cmd/ (GOOS=linux)
// must trace to category (a) or (b), or to a category (c) value that an
// accepted validator checks. A new join of a record field, entry parameter or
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
	var bad []string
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
			if strings.Join(want, "\n") == strings.Join(plain, "\n") {
				continue
			}
			t.Errorf("reviewed site %s changed: leaves %q, reviewed %q", key, plain, want)
			continue
		}
		bad = append(bad, fmt.Sprintf("%s:%d %s %s(%s): %s", s.Rel, s.Pos.Line, s.Func, s.Call, strings.Join(s.Args, ", "), strings.Join(leaves, " | ")))
	}
	for _, b := range bad {
		t.Errorf("unvalidated host path component: %s", b)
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
				t.Errorf("%s entry %q has no reason", name, k)
			}
			if !a.used[name+" "+k] {
				t.Errorf("stale %s entry %q: it matches no join site", name, k)
			}
		}
	}
}

// TestHostPathGuardFlagsFixture shows the guard refuses what it must: an
// unvalidated record field, a field checked only by a regexp that admits '/'
// or "..", an unvalidated entry parameter, a link target, a field passed
// through a helper and a field assigned to a helper's parameter after the
// call; and accepts validated fields, equality to a validated field, a
// checked parameter, readdir names and constants.
func TestHostPathGuardFlagsFixture(t *testing.T) {
	root := filepath.Join(repoRoot(t), "internal", "hostpath", "testdata", "guardfixture")
	fixtureTables := inventoryTables{configTypes: map[string]string{"hostpath/testdata/guardfixture.Config": "fixture configuration"}}
	a, err := loadAnalysis(root, fixtureTables, "./...")
	if err != nil {
		t.Fatal(err)
	}
	flagged := map[string]bool{}
	all := map[string]bool{}
	for _, s := range a.joinSites() {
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
	if len(all) != 13 {
		t.Errorf("fixture join functions = %d, want 13: %v", len(all), all)
	}
}
