package m3teardown

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The 18 November installation's inputs, frozen at the bytes that ran: the
// tool (6754ca3c…), its tests, the installation runbook revision the allowlist
// was reviewed against, and the release's shipped unit and sysusers file
// (f0544afa). The live scripts/lab/m3_lab02_install.py and installation runbook
// are re-pinned for a fresh installation (docs/runbooks/m3-lab02-fresh-cycle.md),
// so this teardown's tests read these copies, never the live files.
const (
	installTool      = "testdata/install-20261118/m3_lab02_install.py"
	installToolTests = "testdata/install-20261118/test_m3_lab02_install.py"
	installRunbook   = "testdata/install-20261118/m3-lab02-installation.md.txt"
	// The release's shipped unit and sysusers file as installed (f0544afa).
	installUnit     = "testdata/install-20261118/agents-cloud-control-plane.service"
	installSysusers = "testdata/install-20261118/agents-cloud-control-plane.conf"
	// SHA-256 of installRunbook (docs/runbooks/m3-lab02-installation.md at 6cbc688a).
	installRunbookSHA256 = "b2cd94213516202d7cd83d02736e908bd151b2db5d98679135d73ff6089880be"
	// SHA-256 of installSysusers (packaging/sysusers.d/agents-cloud-control-plane.conf
	// at f0544afa, the release's share/sysusers.d file).
	installSysusersSHA256 = "648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d"
)

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestProductionPins(t *testing.T) {
	tool := read(t, installTool)
	if s := sha256.Sum256([]byte(tool)); hex.EncodeToString(s[:]) != ToolSHA256 {
		t.Fatal("install tool bytes differ from the pinned 6754ca3c… revision")
	}
	tests := read(t, installToolTests)
	if s := sha256.Sum256([]byte(tests)); hex.EncodeToString(s[:]) != ToolTestSHA256 {
		t.Fatal("install tool tests differ from the pin")
	}
	if s := sha256.Sum256([]byte(read(t, installRunbook))); hex.EncodeToString(s[:]) != installRunbookSHA256 {
		t.Fatal("frozen installation runbook differs from the reviewed revision")
	}
	if s := sha256.Sum256([]byte(FragmentText)); hex.EncodeToString(s[:]) != FragmentSHA256 || !strings.HasPrefix(FragmentSHA256, "2fd3c295") {
		t.Fatal("fragment text does not hash to the recorded 2fd3c295…")
	}
	unit := read(t, installUnit)
	if s := sha256.Sum256([]byte(unit)); hex.EncodeToString(s[:]) != CPUnitSHA256 {
		t.Fatal("shipped control-plane unit differs from the installed pin")
	}
	if !strings.Contains(unit, "ExecStart="+strings.Join(serviceIdentities(false)[CPUnit].Cmdline, " ")+"\n") {
		t.Fatal("control-plane identity differs from the shipped unit")
	}
	for name, pin := range map[string]string{"bin/control-plane": ControlPlaneSHA256, "bin/vmctl": VMCTLSHA256, "bin/node-agent": NodeAgentSHA256, "share/systemd/agents-cloud-control-plane.service": CPUnitSHA256} {
		if !strings.Contains(tool, "'"+name+"': '"+pin+"'") {
			t.Fatalf("release pin %s differs from the install tool", name)
		}
	}
	for name, pin := range map[string]string{FirecrackerName: FirecrackerSHA256, JailerName: JailerSHA256} {
		if !strings.Contains(tool, "'"+name+"': '"+pin+"'") {
			t.Fatalf("runtime pin %s differs from the install tool", name)
		}
	}
	sysusers := read(t, installSysusers)
	if s := sha256.Sum256([]byte(sysusers)); hex.EncodeToString(s[:]) != installSysusersSHA256 {
		t.Fatal("frozen sysusers file differs from the release's 648519ac… file")
	}
	if !strings.Contains(sysusers, `u `+CPUser+` 61003 "`+CPGecos+`" `+NoHome+` `+NoLogin) {
		t.Fatal("control-plane account differs from the shipped sysusers line")
	}
	for _, v := range []string{DatabaseName, DatabaseRole} {
		if !dbIdent.MatchString(v) {
			t.Fatalf("database identity %q is not an install-tool name", v)
		}
	}
	if len(ReceiptPrefixes) != 4 || len(JournalPrefix) != 8 || len(ServicePlanPrefix) != 8 || len(AuthorizedKeyPrefix) != 8 {
		t.Fatal("recorded prefixes changed")
	}
}

// TestFragmentMatchesInstallTool evaluates sshd_fragment() from the tool source.
func TestFragmentMatchesInstallTool(t *testing.T) {
	tool := read(t, installTool)
	start := strings.Index(tool, "def sshd_fragment():")
	end := strings.Index(tool[start:], "% (FWD_USER, PORT)")
	if start < 0 || end < 0 {
		t.Fatal("sshd_fragment not found")
	}
	var b strings.Builder
	for _, m := range regexp.MustCompile(`'((?:[^'\\]|\\.)*)'`).FindAllStringSubmatch(tool[start:start+end], -1) {
		b.WriteString(strings.ReplaceAll(m[1], `\n`, "\n"))
	}
	got := strings.Replace(strings.Replace(b.String(), "%s", ForwardUser, 1), "%d", "18443", 1)
	if got != FragmentText {
		t.Fatalf("fragment differs from the install tool:\n%s", got)
	}
}

// pyPaths resolves the install tool's module-level path constants.
func pyPaths(t *testing.T, tool string) map[string]string {
	t.Helper()
	consts := map[string]string{}
	assign := regexp.MustCompile(`(?m)^([A-Z_]+) = (.+)$`)
	for _, m := range assign.FindAllStringSubmatch(tool, -1) {
		if v, ok := pyExpr(consts, strings.TrimSpace(m[2])); ok {
			consts[m[1]] = v
		}
	}
	return consts
}

var pyItem = regexp.MustCompile(`^(?:Path\('([^']+)'\)|([A-Z_]+)(\.parent)?)(?: / '([^']+)')?$`)

func pyExpr(consts map[string]string, expr string) (string, bool) {
	m := pyItem.FindStringSubmatch(expr)
	if m == nil {
		return "", false
	}
	v := m[1]
	if m[2] != "" {
		base, ok := consts[m[2]]
		if !ok {
			return "", false
		}
		v = base
		if m[3] != "" {
			v = path.Dir(v)
		}
	}
	if m[4] != "" {
		v = path.Join(v, m[4])
	}
	return v, strings.HasPrefix(v, "/")
}

// pyTuple resolves a module-level tuple of path expressions.
func pyTuple(t *testing.T, tool string, consts map[string]string, name string) []string {
	t.Helper()
	i := strings.Index(tool, "\n"+name+" = (")
	if i < 0 {
		t.Fatalf("tuple %s not found", name)
	}
	body := tool[i+len(name)+5:]
	body = body[:strings.Index(body, ")\n")]
	var out []string
	depth, cur := 0, strings.Builder{}
	flush := func() {
		item := strings.TrimSpace(cur.String())
		cur.Reset()
		if item == "" {
			return
		}
		v, ok := pyExpr(consts, item)
		if !ok {
			t.Fatalf("unresolved %s item %q", name, item)
		}
		out = append(out, v)
	}
	for _, r := range body {
		switch {
		case r == '(':
			depth++
		case r == ')':
			depth--
		case r == ',' && depth == 0:
			flush()
			continue
		}
		cur.WriteRune(r)
	}
	flush()
	return out
}

// TestAllowlistEqualsInstallToolHostChanges requires the archive allowlist to
// be exactly the paths that the install tool refuses to find before it
// creates them (its own created-path list), plus the two changes it makes
// through other means: the CP enablement link (journaled "enable") and the
// operator's upload directory for the tool. The product's runtime directory
// is not archived; the helper stop must remove it.
func TestAllowlistEqualsInstallToolHostChanges(t *testing.T) {
	tool := read(t, installTool)
	consts := pyPaths(t, tool)
	if consts["STATE"] != InstallState || consts["RUNTIME"] != RuntimeRoot || consts["SSHD_FRAGMENT"] != SSHDFragment || consts["FWD_HOME"] != ForwardHome || consts["CA_DIR"] != CADir {
		t.Fatalf("install tool constants differ: %v", consts)
	}
	created := map[string]bool{InstallState: true}
	for _, name := range []string{"CP_PATHS", "NODE_PATHS", "ROUTE_PATHS"} {
		for _, p := range pyTuple(t, tool, consts, name) {
			created[p] = true
		}
	}
	want := map[string]bool{}
	for _, e := range Allowlist() {
		want[e.Source] = true
	}
	delete(want, WantsDir+"/"+CPUnit)
	delete(want, ToolDir)
	want[HelperRuntimeDir] = true
	if !equalSets(created, want) {
		t.Fatalf("allowlist differs from the install tool's created-path list:\n tool %v\n want %v", keys(created), keys(want))
	}
	if !strings.Contains(tool, "'"+WantsDir+"/"+CPUnit+"'") {
		t.Fatal("install tool no longer journals the enablement link")
	}

	// The runbook's recorded host-change table.
	rb := read(t, installRunbook)
	start := strings.Index(rb, "## Host changes made by this tool")
	end := strings.Index(rb, "## Teardown checklist (step 4)")
	if start < 0 || end < start {
		t.Fatal("host-change table not found")
	}
	table := rb[start:end]
	tokens := map[string]bool{}
	for _, m := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(table, -1) {
		tokens[strings.TrimSuffix(m[1], "/")] = true
	}
	accountFiles := map[string]bool{"/etc/passwd": true, "/etc/group": true, "/etc/shadow": true}
	for tok := range tokens {
		if !strings.HasPrefix(tok, "/") {
			continue
		}
		covered := LeftInPlace[tok] != "" || accountFiles[tok]
		for _, e := range Allowlist() {
			if e.Origin == OriginTool && under(tok, e.Source) {
				covered = true
			}
		}
		if !covered {
			t.Fatalf("recorded host change %s is outside the allowlist", tok)
		}
	}
	for _, e := range Allowlist() {
		switch {
		case e.Origin != OriginTool:
		case e.Link:
			if !tokens["multi-user.target.wants"] {
				t.Fatal("enablement link missing from the recorded host changes")
			}
		case e.Source == ToolDir:
			if !strings.Contains(rb[end:], "`"+ToolDir+"`") {
				t.Fatal("tool directory missing from the teardown checklist")
			}
		default:
			if !tokens[e.Source] {
				t.Fatalf("tool allowlist entry %s is not a recorded host change", e.Source)
			}
		}
	}
	for _, a := range Accounts() {
		if !tokens[a.Name] {
			t.Fatalf("account %s is not a recorded host change", a.Name)
		}
	}
	if !tokens["ac_m3_*"] {
		t.Fatal("database is not a recorded host change")
	}
	// The checklist's product installation paths are the product entries.
	checklist := rb[end:]
	for _, e := range Allowlist() {
		if e.Origin == OriginProduct {
			name := e.Source
			if strings.HasPrefix(name, DataRoot+"/service-") {
				name = "DATA/service-*"
			}
			if strings.HasPrefix(name, UnitDir+"/") {
				continue
			}
			if !strings.Contains(checklist, "`"+name+"`") {
				t.Fatalf("product entry %s is not in the teardown checklist", e.Source)
			}
		}
	}
}

// TestJournalCoveredByAllowlist requires every journaled change to be
// reversed by the allowlist, an account or database step, or listed as left.
func TestJournalCoveredByAllowlist(t *testing.T) {
	counts := map[string]int{}
	for _, l := range ExpectedJournal() {
		counts[l.Command]++
		switch l.Kind {
		case "file", "directory":
			covered := LeftInPlace[l.Target] != ""
			for _, e := range Allowlist() {
				if under(l.Target, e.Source) {
					covered = true
				}
			}
			if !covered {
				t.Fatalf("journaled %s %s is not covered", l.Kind, l.Target)
			}
		case "account":
			if _, ok := accountSpec(l.Target); !ok {
				t.Fatalf("journaled account %s is not removed", l.Target)
			}
		case "postgres-role":
			if l.Target != DatabaseRole {
				t.Fatal("role differs")
			}
		case "postgres-database":
			if l.Target != DatabaseName {
				t.Fatal("database differs")
			}
		case "enable", "start", "removed":
		default:
			t.Fatalf("unknown journal kind %s", l.Kind)
		}
	}
	want := map[string]int{"route-account": 8, "cp-prepare": 27, "cp-start": 4, "node-prepare": 18}
	for k, v := range want {
		if counts[k] != v {
			t.Fatalf("expected journal for %s has %d lines, want %d", k, counts[k], v)
		}
	}
	if len(ExpectedJournal()) != 57 {
		t.Fatal("expected journal must be the recorded 57 lines")
	}
	tool := read(t, installTool)
	if n := strings.Count(tool, "journal('"); n != 18 {
		t.Fatalf("install tool journal call sites changed (%d); review ExpectedJournal", n)
	}
}

func TestCheckJournal(t *testing.T) {
	build := func(lines []JournalLine, mutate func(i int, m map[string]any)) []byte {
		var b bytes.Buffer
		for i, l := range lines {
			m := map[string]any{"command": l.Command, "kind": l.Kind, "target": l.Target, "time": "2026-11-18T06:24:00Z"}
			if l.Target == ticketSourceMarker {
				m["target"] = "/root/ticket"
			}
			for k, v := range l.Extra {
				m[k] = v
			}
			if mutate != nil {
				mutate(i, m)
			}
			b.Write(canonical(m))
			b.WriteByte('\n')
		}
		return b.Bytes()
	}
	bind := func(raw []byte) func() {
		old := JournalPrefix
		JournalPrefix = digest(raw)[:8]
		return func() { JournalPrefix = old }
	}
	raw := build(ExpectedJournal(), nil)
	restore := bind(raw)
	j, err := checkJournal(raw)
	restore()
	if err != nil || j.TicketSource != "/root/ticket" || j.Lines != 57 {
		t.Fatalf("valid journal refused: %v %+v", err, j)
	}
	cases := map[string][]byte{
		"extra key": build(ExpectedJournal(), func(i int, m map[string]any) {
			if i == 3 {
				m["secret"] = "x"
			}
		}),
		"wrong uid": build(ExpectedJournal(), func(i int, m map[string]any) {
			if m["kind"] == "account" && m["command"] == "node-prepare" {
				m["uid"] = 61003
			}
		}),
		"time backwards": build(ExpectedJournal(), func(i int, m map[string]any) {
			if i == 5 {
				m["time"] = "2026-11-18T06:00:00Z"
			}
		}),
		"other day": build(ExpectedJournal(), func(i int, m map[string]any) { m["time"] = "2026-11-19T06:00:00Z" }),
		"ticket relative": build(ExpectedJournal(), func(i int, m map[string]any) {
			if m["kind"] == "removed" && m["command"] == "node-prepare" {
				m["target"] = "ticket"
			}
		}),
		"reordered":  build(append(append([]JournalLine{}, ExpectedJournal()[1:2]...), append(ExpectedJournal()[:1:1], ExpectedJournal()[2:]...)...), nil),
		"no newline": bytes.TrimSuffix(raw, []byte("\n")),
	}
	for name, c := range cases {
		restore := bind(c)
		if _, err := checkJournal(c); err == nil {
			t.Fatalf("%s accepted", name)
		}
		restore()
	}
}

func TestPrintAllowlistNamesEveryEntry(t *testing.T) {
	var b bytes.Buffer
	PrintAllowlist(&b)
	for _, e := range Allowlist() {
		if !strings.Contains(b.String(), e.Source+" -> "+e.Target) {
			t.Fatalf("allowlist output omits %s", e.Source)
		}
	}
	for _, a := range Accounts() {
		if !strings.Contains(b.String(), "userdel "+a.Name) {
			t.Fatalf("allowlist output omits account %s", a.Name)
		}
	}
}

func TestParseAccount(t *testing.T) {
	spec, _ := accountSpec(CPUser)
	passwd := "root:x:0:0:root:/root:/bin/bash\nagents-cloud-cp:x:987:987:Agents Cloud control plane:/nonexistent:/usr/sbin/nologin\n"
	group := "root:x:0:\nagents-cloud-cp:x:987:\n"
	a, err := parseAccount(spec, passwd, group, "", "")
	if err != nil || !equalAccount(a, expectedAccount(spec)) {
		t.Fatalf("exact account not recognized: %+v %v", a, err)
	}
	a, _ = parseAccount(spec, passwd, group+"docker:x:999:agents-cloud-cp\n", "agents-cloud-cp:100000:65536\n", "")
	if equalAccount(a, expectedAccount(spec)) || len(a.MemberOf) != 1 || len(a.SubIDs) != 1 {
		t.Fatalf("membership or subordinate ids not visible: %+v", a)
	}
	if _, err = parseAccount(spec, "bad", group, "", ""); err == nil {
		t.Fatal("invalid passwd accepted")
	}
}

func equalSets(a, b map[string]bool) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

func keys(m map[string]bool) []string {
	out := []string{}
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestHelperDelegationMatchesProduct ties the helper's expected cgroup to the
// product code that places it (see HelperSupervisorCgroup), and checks that
// the node and CP units cannot leave their unit cgroups.
func TestHelperDelegationMatchesProduct(t *testing.T) {
	for file, want := range map[string][]string{
		"../hostruntime/cgroup.go": {
			`const DelegatedCgroupRoot = "/sys/fs/cgroup/system.slice/agents-cloud-helper.service"`,
			`const delegatedCgroupRelative = "/system.slice/agents-cloud-helper.service"`,
		},
		"../hostruntime/cgroup_linux.go": {
			`supervisor := filepath.Join(DelegatedCgroupRoot, "supervisor")`,
			`os.WriteFile(filepath.Join(supervisor, "cgroup.procs"), []byte(strconv.Itoa(os.Getpid())), 0644)`,
			`strings.TrimSpace(member) != "0::"+delegatedCgroupRelative+"/supervisor"`,
		},
		"../../cmd/node-agent/helper.go": {
			`if cfg.SmokeProfileFile != "" {`,
			`hostruntime.PrepareDelegatedCgroups(ctx, profile, limits...)`,
		},
		"../serviceinstall/plan.go":  {`const configRoot = "/etc/agents-cloud-services"`},
		"../serviceinstall/apply.go": {`helper["smoke_profile_file"] = configRoot + "/smoke-profile.json"`, `add(configRoot+"/smoke-profile.json", *p.SmokeProfile, maxJSON, 0600)`},
	} {
		text := read(t, file)
		for _, w := range want {
			if !strings.Contains(text, w) {
				t.Fatalf("%s no longer contains %q: re-review the helper cgroup expectation", file, w)
			}
		}
	}
	if HelperSupervisorCgroup != "/system.slice/agents-cloud-helper.service/supervisor" || HelperSmokeProfile != "/etc/agents-cloud-services/smoke-profile.json" || HelperUnit != "agents-cloud-helper.service" {
		t.Fatal("helper delegation constants differ from the product")
	}
	units := read(t, "../serviceinstall/units.go")
	node := units[strings.Index(units, "node := `"):strings.Index(units, "helper := `")]
	helper := units[strings.Index(units, "helper := `"):strings.Index(units, "if p.Forwarding != nil")]
	if strings.Contains(node, "Delegate") || !strings.Contains(node, "ProtectControlGroups=yes") || !strings.Contains(node, "User=61002") {
		t.Fatal("node unit could leave its unit cgroup")
	}
	if !strings.Contains(helper, "Delegate=cpu memory pids") || !strings.Contains(helper, "User=root") {
		t.Fatal("helper unit delegation differs")
	}
	cp := read(t, installUnit)
	if strings.Contains(cp, "Delegate") || !strings.Contains(cp, "ProtectControlGroups=yes") || !strings.Contains(cp, "User=agents-cloud-cp") {
		t.Fatal("control-plane unit could leave its unit cgroup")
	}
	if ids := serviceIdentities(true); ids[CPUnit].Cgroup != "/system.slice/"+CPUnit || ids[NodeUnit].Cgroup != "/system.slice/"+NodeUnit || ids[HelperUnit].Cgroup != HelperSupervisorCgroup {
		t.Fatal("only the helper may expect its delegated leaf")
	}
	if ids := serviceIdentities(false); ids[HelperUnit].Cgroup != "/system.slice/"+HelperUnit {
		t.Fatal("an undelegated helper must expect its unit cgroup")
	}
}
