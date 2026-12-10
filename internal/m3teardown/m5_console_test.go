package m3teardown

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// revS5ConsoleTail is REV_S5's console_tail_linux.go (the bytes HELPER_A5
// and HELPER_B5 were built from), frozen: `git show
// 209328d6:internal/hostruntime/console_tail_linux.go` (blob c971b557).
const (
	revS5ConsoleTail       = "testdata/rev-s5-console-tail/console_tail_linux.go.txt"
	revS5ConsoleTailSHA256 = "28e66f651206654ebe364b6de5aff25a3ada0a8d31e5f921956609fcd627fb30"
)

// r8Live maps a frozen pre-rename on-host name to the live product's. The
// on-host rename (rename slice R8) renamed the product's names; this tool
// keeps the frozen ones, and the checks of the live source below compare
// through this map, so the product's code is still the reviewed code with
// only the names changed.
var r8Live = strings.NewReplacer(
	"/var/lib/agents-cloud-helper", "/var/lib/shapebox-helper",
	"agents-cloud-helper.service", "shapebox-helper.service",
	"/etc/agents-cloud-services", "/etc/shapebox-services",
)

func r8LiveAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = r8Live.Replace(s)
	}
	return out
}

// TestM5ConsoleTailIsTheHelpersTree binds the console tail r4 archives to
// the REV_S5 source that writes it on lab02 (internal/hostruntime/
// console_tail_linux.go at 209328d6, frozen here): its fixed root, the
// MkdirAll of its parent, its modes, its file names and its bounds. The live
// source (the integration branch's, changed since by #655's review in how it
// checks the parents) keeps the same root, names and bounds. It also
// requires that no other product source names /var/lib/agents-cloud-helper,
// so the tail is the only writer of the tree r4 renames whole.
func TestM5ConsoleTailIsTheHelpersTree(t *testing.T) {
	read := func(p string) string {
		t.Helper()
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	frozen, live := read(revS5ConsoleTail), read("../hostruntime/console_tail_linux.go")
	if got := digest([]byte(frozen)); got != revS5ConsoleTailSHA256 {
		t.Fatalf("%s is %s, not REV_S5's bytes %s", revS5ConsoleTail, got, revS5ConsoleTailSHA256)
	}
	both := []string{
		`var consoleDiagnosticsRoot = "` + HelperConsole + `"`,
		fmt.Sprintf("consoleTailFileBytes = %d << 10", consoleTailFileBytes>>10),
		fmt.Sprintf("consoleTailRuntimesPerOwner = %d", consoleTailRuntimesPerOwner),
		fmt.Sprintf("consoleTailOwners = %d", consoleTailOwners),
		`unix.Mkdir(dir, 0700)`,
		`owner := "base"`,
		`t := &consoleTail{path: filepath.Join(dir, runtimeID+".log")}`,
		`unix.Rename(t.path, t.path+".1")`,
		`unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC|unix.O_APPEND|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)`,
		`operationPattern.MatchString(runtimeID)`,
	}
	for name, c := range map[string]struct {
		src  string
		want []string
	}{
		"REV_S5 (frozen)": {frozen, append(both, `os.MkdirAll(filepath.Dir(dir), 0700)`)},
		"live":            {live, append(r8LiveAll(both), `unix.Mkdir(p, 0700)`)},
	} {
		for _, w := range c.want {
			if !strings.Contains(c.src, w) {
				t.Errorf("%s console_tail_linux.go lacks %s", name, w)
			}
		}
	}
	if filepath.Dir(HelperConsole) != HelperConsoleRoot || filepath.Dir(HelperConsoleRoot) != "/var/lib" {
		t.Fatal("the tail's parent is not a direct child of /var/lib")
	}
	// The only product sources that name the tree in a string: the tail
	// (under its renamed name since R8) and this binding.
	var writers, liveWriters []string
	for _, top := range []string{"../../internal", "../../cmd"} {
		err := filepath.Walk(top, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if info.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return nil
			}
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if strings.Contains(string(raw), `"`+HelperConsoleRoot) {
				writers = append(writers, filepath.ToSlash(p))
			}
			if strings.Contains(string(raw), `"`+r8Live.Replace(HelperConsoleRoot)) {
				liveWriters = append(liveWriters, filepath.ToSlash(p))
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	want := "../../internal/m3teardown/m5_console.go"
	if strings.Join(writers, " ") != want {
		t.Fatalf("product sources naming %s: %v, want %s", HelperConsoleRoot, writers, want)
	}
	if want := "../../internal/hostruntime/console_tail_linux.go"; strings.Join(liveWriters, " ") != want {
		t.Fatalf("product sources naming %s: %v, want %s", r8Live.Replace(HelperConsoleRoot), liveWriters, want)
	}
}

// TestM5ConsoleTailBindsOnlyTheREVS5Install: the W2⁗ install (release A5,
// CurrentM5) binds the tail as one required, exact archive move into the
// /var/lib anchor, before the install journal; no earlier installation or
// abandon binding does (their helpers have no tail).
func TestM5ConsoleTailBindsOnlyTheREVS5Install(t *testing.T) {
	if CurrentM5 != InstallM520261204 || !InstallM520261204.M5.ConsoleTail {
		t.Fatal("the bound W2⁗ install must bind the console tail (N1)")
	}
	useInstall(t, CurrentM5)
	var got []int
	list := Allowlist()
	for i, e := range list {
		if e.Source == HelperConsoleRoot || e.Origin == OriginHelper || strings.HasPrefix(e.Source, HelperConsoleRoot) {
			got = append(got, i)
		}
	}
	if len(got) != 1 {
		t.Fatalf("console tail entries %v", got)
	}
	i := got[0]
	want := EntrySpec{Source: HelperConsoleRoot, Target: Anchors[2] + "/helper-console", Origin: OriginHelper, Mutation: exact}
	if list[i] != want {
		t.Fatalf("console tail entry %+v, want %+v", list[i], want)
	}
	if i+1 != len(list)-1 || list[i+1].Source != InstallState {
		t.Fatalf("the console tail entry is %d of %d, not just before the install journal", i, len(list))
	}
	if Anchors[2] != "/var/lib/.agents-cloud-recovery-"+CurrentM5.Name {
		t.Fatalf("/var/lib anchor %s", Anchors[2])
	}
	// /var/lib is a preserved listing, and the tree is the one name of it
	// that may leave (with the other allowlisted sources and the anchor).
	if !contains(preservedListings(), "/var/lib") || !volatileNames("/var/lib")[filepath.Base(HelperConsoleRoot)] {
		t.Fatal("the /var/lib listing does not let the console tail leave")
	}
	var text strings.Builder
	PrintAllowlist(&text)
	for _, w := range []string{
		"binding: helper guest console tail /var/lib/agents-cloud-helper (N1: required;",
		fmt.Sprintf("at most %d bytes", consoleTailFileBytes),
		fmt.Sprintf("step %s: %s -> %s [product_helper_runtime,exact]\n", archiveStep(i), HelperConsoleRoot, want.Target),
	} {
		if !strings.Contains(text.String(), w) {
			t.Fatalf("allowlist lacks %q:\n%s", w, text.String())
		}
	}
	for _, in := range []*Installation{Install20261118, Install20261119, InstallM520261120, InstallM520261122, InstallM520261127, InstallM520261130,
		InstallM5W3cAbandon, InstallM5W5Abandon, InstallM5W3ppAbandon, InstallM5W3ppColdAbandon, InstallM5W3ppColdAttachAbandon, InstallM5W5pppAbandon} {
		useInstall(t, in)
		if consoleTail() {
			t.Fatalf("%s binds a console tail", in.Name)
		}
		for _, e := range Allowlist() {
			if e.Origin == OriginHelper || strings.HasPrefix(e.Source, HelperConsoleRoot) {
				t.Fatalf("%s allowlists %s", in.Name, e.Source)
			}
		}
		var b strings.Builder
		PrintAllowlist(&b)
		if strings.Contains(b.String(), "console tail") {
			t.Fatalf("%s's allowlist names a console tail", in.Name)
		}
	}
}

// consoleInv is a console tail inventory as the tail makes it, the
// helper's root:61002: paths ending in "/" are 0700 directories, others
// 0600 files of n bytes.
func consoleInv(paths map[string]int64) Inventory {
	inv := Inventory{".": {Kind: "dir", Mode: 0o700, GID: NodeGID}, "console": {Kind: "dir", Mode: 0o700, GID: NodeGID}}
	for p, n := range paths {
		if strings.HasSuffix(p, "/") {
			inv[strings.TrimSuffix(p, "/")] = Record{Kind: "dir", Mode: 0o700, GID: NodeGID}
		} else {
			inv[p] = Record{Kind: "file", Mode: 0o600, GID: NodeGID, Size: n}
		}
	}
	return inv
}

// TestCheckConsoleTailShape: the tail's tree is accepted exactly in the
// shapes the tail makes (empty, a refused launch's empty file, a rotated
// pair, every bound at its limit), and each departure refuses.
func TestCheckConsoleTailShape(t *testing.T) {
	useInstall(t, CurrentM5)
	e := &Env{}
	const o, r, r2 = "4e17ad4dd623897b8245f42335ccc7c9", "85953374cbc838f3298516bfaba61ff1", "8f6031a36244d5309715b25455eb6fdf"
	id := func(i int) string { return fmt.Sprintf("%032x", i+1) }
	full := map[string]int64{}
	for i := 0; i < consoleTailOwners; i++ {
		full["console/"+id(i)+"/"] = 0
	}
	for i := 0; i < consoleTailRuntimesPerOwner; i++ {
		full["console/"+id(0)+"/"+id(100+i)+".log"] = consoleTailFileBytes
		full["console/"+id(0)+"/"+id(100+i)+".log.1"] = consoleTailFileBytes
	}
	for name, paths := range map[string]map[string]int64{
		"empty (no launch yet)":               {},
		"a refused launch's empty tail (N12)": {"console/" + o + "/": 0, "console/" + o + "/" + r + ".log": 0},
		"rotated pair and a second runtime":   {"console/" + o + "/": 0, "console/" + o + "/" + r + ".log": 10, "console/" + o + "/" + r + ".log.1": 32768, "console/" + o + "/" + r2 + ".log": 5},
		"base owner":                          {"console/base/": 0, "console/base/" + r + ".log": 1},
		"an owner directory without a file":   {"console/" + o + "/": 0},
		"every bound at its limit":            full,
	} {
		if err := e.checkConsoleTail(consoleInv(paths)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	base := func() Inventory {
		return consoleInv(map[string]int64{"console/" + o + "/": 0, "console/" + o + "/" + r + ".log": 10})
	}
	set := func(k string, rec Record) func(Inventory) {
		return func(inv Inventory) { inv[k] = rec }
	}
	file := func(mode uint32, n int64) Record { return Record{Kind: "file", Mode: mode, GID: NodeGID, Size: n} }
	dirRec := func(mode uint32) Record { return Record{Kind: "dir", Mode: mode, GID: NodeGID} }
	over := func(owners, runtimes int) func(Inventory) {
		return func(inv Inventory) {
			for i := 0; i < owners; i++ {
				inv["console/"+id(i)] = dirRec(0o700)
			}
			for i := 0; i < runtimes; i++ {
				inv["console/"+o+"/"+id(200+i)+".log"] = file(0o600, 1)
			}
		}
	}
	for name, c := range map[string]struct {
		edit func(Inventory)
		want string
	}{
		"no console directory": {func(inv Inventory) {
			delete(inv, "console")
			delete(inv, "console/"+o)
			delete(inv, "console/"+o+"/"+r+".log")
		}, "path missing"},
		"root mode 0755":             {set(".", dirRec(0o755)), "shape"},
		"root is a file":             {set(".", file(0o700, 0)), "shape"},
		"root not root-owned":        {set(".", Record{Kind: "dir", Mode: 0o700, UID: 61002, GID: NodeGID}), "shape"},
		"root group root":            {set(".", Record{Kind: "dir", Mode: 0o700}), "shape"},
		"console mode 0750":          {set("console", dirRec(0o750)), "shape"},
		"console group root":         {set("console", Record{Kind: "dir", Mode: 0o700}), "shape"},
		"owner group root":           {set("console/"+o, Record{Kind: "dir", Mode: 0o700}), "shape"},
		"runtime group root":         {set("console/"+o+"/"+r+".log", Record{Kind: "file", Mode: 0o600, Size: 1}), "shape"},
		"runtime group 1":            {set("console/"+o+"/"+r+".log", Record{Kind: "file", Mode: 0o600, GID: 1, Size: 1}), "shape"},
		"a foreign file beside":      {set("other", file(0o600, 1)), "shape"},
		"a foreign directory beside": {set("console.old", dirRec(0o700)), "shape"},
		"a file in console/":         {set("console/"+r+".log", file(0o600, 1)), "shape"},
		"owner not an ID":            {set("console/owner", dirRec(0o700)), "shape"},
		"owner upper-case hex":       {set("console/"+strings.ToUpper(o), dirRec(0o700)), "shape"},
		"owner of 31 hex":            {set("console/"+o[1:], dirRec(0o700)), "shape"},
		"owner of 33 hex":            {set("console/"+o+"0", dirRec(0o700)), "shape"},
		"runtime of 31 hex":          {set("console/"+o+"/"+r[1:]+".log", file(0o600, 1)), "shape"},
		"runtime of 33 hex":          {set("console/"+o+"/"+r+"0.log.1", file(0o600, 1)), "shape"},
		"owner is a file":            {set("console/"+r2, file(0o700, 0)), "shape"},
		"owner mode 0755":            {set("console/"+o, dirRec(0o755)), "shape"},
		"runtime not an ID":          {set("console/"+o+"/serial.log", file(0o600, 1)), "shape"},
		"runtime .log.2":             {set("console/"+o+"/"+r+".log.2", file(0o600, 1)), "shape"},
		"runtime .txt":               {set("console/"+o+"/"+r+".txt", file(0o600, 1)), "shape"},
		"runtime without suffix":     {set("console/"+o+"/"+r, file(0o600, 1)), "shape"},
		"runtime mode 0644":          {set("console/"+o+"/"+r+".log", file(0o644, 1)), "shape"},
		"runtime owned by 61002":     {set("console/"+o+"/"+r+".log", Record{Kind: "file", Mode: 0o600, UID: 61002, GID: NodeGID, Size: 1}), "shape"},
		"runtime is a directory":     {set("console/"+o+"/"+r2+".log", dirRec(0o700)), "shape"},
		"runtime is a symlink":       {set("console/"+o+"/"+r2+".log", Record{Kind: "symlink", Mode: 0o777, Target: "/etc/shadow"}), "shape"},
		"runtime over 32 KiB":        {set("console/"+o+"/"+r+".log", file(0o600, consoleTailFileBytes+1)), "shape"},
		"nested below a runtime":     {set("console/"+o+"/"+r2+"/x.log", file(0o600, 1)), "shape"},
		"runtime of an unlisted owner": {func(inv Inventory) {
			inv["console/"+r2+"/"+r+".log"] = file(0o600, 1)
		}, "shape"},
		"five runtimes for one owner": {over(0, consoleTailRuntimesPerOwner), "runtimes, more than the tail keeps"},
		"65 owners":                   {over(consoleTailOwners, 0), "owners, more than the tail keeps"},
	} {
		inv := base()
		c.edit(inv)
		if err := e.checkConsoleTail(inv); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", name, err, c.want)
		}
	}
	// An installation without the tail never accepts one.
	useInstall(t, InstallM520261130)
	if err := e.checkConsoleTail(base()); err == nil || !strings.Contains(err.Error(), "keeps no console tail") {
		t.Fatalf("an installation without the tail checked one: %v", err)
	}
}
