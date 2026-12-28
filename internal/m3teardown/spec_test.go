package m3teardown

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Each installation's inputs, frozen at the bytes that ran: the install tool,
// its tests, the installation runbook revision the allowlist was reviewed
// against, and the release's shipped unit and sysusers file. The live
// scripts/lab/m3_lab02_install.py and installation runbook are re-pinned for
// every fresh installation (docs/runbooks/m3-lab02-fresh-cycle.md), so these
// tests read the copies, never the live files. Both sets stay: TestMain runs
// the package once per installation.
type frozenInputs struct {
	dir string
	// SHA-256 of the runbook copy (docs/runbooks/m3-lab02-installation.md at
	// 6cbc688a for 18 November, at e38e5bd0, the phase-D checkout, for 19 November).
	runbookSHA256 string
	// SHA-256 of the sysusers copy (packaging/sysusers.d/agents-cloud-control-plane.conf
	// at the release commit: f0544afa and 85718976 ship the same file).
	sysusersSHA256 string
}

var frozen = map[string]frozenInputs{
	"m3-20261118": {"testdata/install-20261118", "b2cd94213516202d7cd83d02736e908bd151b2db5d98679135d73ff6089880be", "648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d"},
	"m3-20261119": {"testdata/install-20261119", "aafe28b1b5ee4f349a50249cf19cf382fb7592a8cc4e2ed27b7ff9769521a2eb", "648519acd4569dcfde2e61e528a42a86dcc79a403ded6265831bd3467e33663d"},
}

func frozenSet() frozenInputs {
	fi, ok := frozen[selected.Name]
	if !ok {
		panic("no frozen inputs for " + selected.Name)
	}
	return fi
}

func installTool() string      { return frozenSet().dir + "/m3_lab02_install.py" }
func installToolTests() string { return frozenSet().dir + "/test_m3_lab02_install.py" }
func installRunbook() string   { return frozenSet().dir + "/m3-lab02-installation.md.txt" }

// The release's shipped unit and sysusers file as installed.
func installUnit() string     { return frozenSet().dir + "/agents-cloud-control-plane.service" }
func installSysusers() string { return frozenSet().dir + "/agents-cloud-control-plane.conf" }

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestProductionPins(t *testing.T) {
	tool := read(t, installTool())
	if s := sha256.Sum256([]byte(tool)); hex.EncodeToString(s[:]) != ToolSHA256 {
		t.Fatalf("install tool bytes differ from the pinned %s… revision", ToolSHA256[:8])
	}
	tests := read(t, installToolTests())
	if s := sha256.Sum256([]byte(tests)); hex.EncodeToString(s[:]) != ToolTestSHA256 {
		t.Fatal("install tool tests differ from the pin")
	}
	if s := sha256.Sum256([]byte(read(t, installRunbook()))); hex.EncodeToString(s[:]) != frozenSet().runbookSHA256 {
		t.Fatal("frozen installation runbook differs from the reviewed revision")
	}
	if s := sha256.Sum256([]byte(FragmentText)); hex.EncodeToString(s[:]) != FragmentSHA256 || !strings.HasPrefix(FragmentSHA256, "2fd3c295") {
		t.Fatal("fragment text does not hash to the recorded 2fd3c295…")
	}
	unit := read(t, installUnit())
	if s := sha256.Sum256([]byte(unit)); hex.EncodeToString(s[:]) != CPUnitSHA256 {
		t.Fatal("shipped control-plane unit differs from the installed pin")
	}
	if !strings.Contains(unit, "ExecStart="+strings.Join(serviceIdentities(cpAccount(labCPID, labCPID), false)[CPUnit].Cmdline, " ")+"\n") {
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
	sysusers := read(t, installSysusers())
	if s := sha256.Sum256([]byte(sysusers)); hex.EncodeToString(s[:]) != frozenSet().sysusersSHA256 {
		t.Fatal("frozen sysusers file differs from the release's 648519ac… file")
	}
	// The release asks for 61003, which the lab object store holds, so the
	// installed account has an allocated system ID read from the receipt;
	// that requested ID itself is never accepted.
	if !strings.Contains(sysusers, `u `+CPUser+` 61003 "`+CPGecos+`" `+NoHome+` `+NoLogin) || ObjectStoreU != 61003 || validCPAccount(cpAccount(ObjectStoreU, ObjectStoreU)) {
		t.Fatal("control-plane account differs from the shipped sysusers line")
	}
	for _, v := range []string{DatabaseName, DatabaseRole} {
		if !dbIdent.MatchString(v) {
			t.Fatalf("database identity %q is not an install-tool name", v)
		}
	}
	if len(ReceiptPrefixes) != 4 || (JournalPrefix != "" && len(JournalPrefix) != 8) {
		t.Fatal("recorded prefixes changed")
	}
	for _, p := range append([]string{ServicePlanPrefix, AuthorizedKeyPrefix}, ReceiptPrefixes["route-account"], ReceiptPrefixes["cp-prepare"], ReceiptPrefixes["cp-start"], ReceiptPrefixes["node-prepare"]) {
		if len(p) != 8 && len(p) != 64 {
			t.Fatalf("recorded pin %q is neither a report prefix nor a full SHA-256", p)
		}
	}
	checkInstallationNaming(t, tool)
}

// checkInstallationNaming ties the installation's paths and inputs to the
// frozen tool: the tool directory and stage follow the runbook naming, and
// the release and candidate it read, its relay share and its node account
// are the installation's.
func checkInstallationNaming(t *testing.T, tool string) {
	t.Helper()
	in := selected
	day := strings.ReplaceAll(in.Day, "-", "")
	if in.Name != "m3-"+day || ToolDir != LabRoot+"/m3-install-"+ToolSHA256[:8]+"-"+day || Stage != LabRoot+"/m3-teardown-"+day || StateDir != Stage+"/state" {
		t.Fatalf("installation naming differs: %s %s %s", in.Name, ToolDir, Stage)
	}
	if in.TicketSource != "" && path.Dir(in.TicketSource) != ToolDir {
		t.Fatal("recorded ticket source is not the uploaded copy in the tool directory")
	}
	consts := pyPaths(t, tool)
	if len(in.Inputs) != 2 || path.Dir(consts["RELEASE_DIR"]) != in.Inputs[0] || consts["RELEASE_DIR"] != in.Inputs[0]+"/extracted" || consts["CANDIDATE"] != in.Inputs[1] || path.Dir(in.Inputs[1]) != DesktopImages {
		t.Fatalf("release or candidate input differs from the install tool: %v %s %s", in.Inputs, consts["RELEASE_DIR"], consts["CANDIDATE"])
	}
	relay := regexp.MustCompile(`(?m)^RELAY_PROJECT_PERCENT = (\d+)$`).FindStringSubmatch(tool)
	if (in.RelayProjectPercent == 0) != (relay == nil) || (relay != nil && relay[1] != fmt.Sprint(in.RelayProjectPercent)) {
		t.Fatalf("relay share %d differs from the install tool %v", in.RelayProjectPercent, relay)
	}
	if !strings.Contains(tool, fmt.Sprintf("NODE_UID = %d", NodeUID)) {
		t.Fatal("node account differs from the install tool")
	}
}

// TestFragmentMatchesInstallTool evaluates sshd_fragment() from the tool source.
func TestFragmentMatchesInstallTool(t *testing.T) {
	tool := read(t, installTool())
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
	tool := read(t, installTool())
	consts := pyPaths(t, tool)
	if consts["STATE"] != InstallState || consts["RUNTIME"] != RuntimeRoot || consts["SSHD_FRAGMENT"] != SSHDFragment || consts["FWD_HOME"] != ForwardHome || consts["CA_DIR"] != CADir {
		t.Fatalf("install tool constants differ: %v", consts)
	}
	created := map[string]bool{InstallState: true}
	if consts["CANDIDATE"] == "" || consts["RELEASE_DIR"] == "" {
		t.Fatal("install tool input constants not resolved")
	}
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
	rb := read(t, installRunbook())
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
		// /run/sshd is a host change only when ssh.service was inactive
		// (18 November: left in place); on 19 November it was not created.
		covered := LeftInPlace[tok] != "" || accountFiles[tok] || (tok == RunSSHD && selected.SSHActive)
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
			// The 18 November runbook names the directory; later revisions name
			// its pattern, which checkInstallationNaming binds ToolDir to.
			if !strings.Contains(rb[end:], "`"+ToolDir+"`") && !strings.Contains(rb[end:], "`"+LabRoot+"/m3-install-<TOOL8>-<DAY>`") {
				t.Fatal("tool directory missing from the teardown checklist")
			}
		default:
			if !tokens[e.Source] {
				t.Fatalf("tool allowlist entry %s is not a recorded host change", e.Source)
			}
		}
	}
	for _, a := range Accounts(cpAccount(0, 0)) {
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
			if !fixedAccountName(l.Target) {
				t.Fatalf("journaled account %s is not removed", l.Target)
			}
		case "reload":
			// Reversed by the sshd step, which reloads ssh.service after the
			// fragment is archived when it is active.
			if l.Target != SSHUnit || !selected.SSHActive {
				t.Fatalf("unexpected reload of %s", l.Target)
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
	tool := read(t, installTool())
	if n := strings.Count(tool, "journal('"); n != 18 {
		t.Fatalf("install tool journal call sites changed (%d); review ExpectedJournal", n)
	}
}

// TestToolJournalLineIsPythonJSONDumps: the byte form checkJournal requires
// is what the frozen install tool writes (json.dumps(entry, sort_keys=True),
// one line per entry). The golden lines are Python 3 output for two entries of
// the 19 November run.
func TestToolJournalLineIsPythonJSONDumps(t *testing.T) {
	tool := read(t, installTool())
	if !strings.Contains(tool, "os.write(fd, (json.dumps(entry, sort_keys=True) + '\\n').encode())") {
		t.Fatal("install tool no longer writes json.dumps(entry, sort_keys=True); review toolJournalLine")
	}
	golden := map[string]map[string]any{
		`{"command": "node-prepare", "gid": 61002, "group": "agents-cloud", "kind": "account", "target": "agents-cloud", "time": "2026-11-19T11:44:49Z", "uid": 61002}`: {
			"uid": json.Number("61002"), "group": "agents-cloud", "gid": json.Number("61002"), "time": "2026-11-19T11:44:49Z", "command": "node-prepare", "kind": "account", "target": "agents-cloud"},
		`{"command": "cp-prepare", "creator": "vmctl node-ca-init", "kind": "directory", "target": "/etc/agents-cloud/private/node-ca", "time": "2026-11-19T11:43:20Z"}`: {
			"creator": "vmctl node-ca-init", "time": "2026-11-19T11:43:20Z", "command": "cp-prepare", "kind": "directory", "target": "/etc/agents-cloud/private/node-ca"},
	}
	for want, m := range golden {
		got, err := toolJournalLine(m)
		if err != nil || string(got) != want {
			t.Fatalf("toolJournalLine = %s, %v; want %s", got, err, want)
		}
	}
	for _, bad := range []map[string]any{{"k": "caf\u00e9"}, {"k": "a\"b"}, {"k": "a\nb"}, {"k": true}, {"k": json.Number("1.5")}, {"k": 1.5}} {
		if _, err := toolJournalLine(bad); err == nil {
			t.Fatalf("toolJournalLine accepted %v", bad)
		}
	}
}

func TestCheckJournal(t *testing.T) {
	// One time for every line: inside the installation window, or on its day.
	at := func(clock string) string { return selected.Day + "T" + clock + "Z" }
	base, earlier, outside := at("06:24:00"), at("06:00:00"), ""
	ticket := "/root/ticket"
	if selected.JournalFrom != "" {
		base, earlier, outside = at("11:44:00"), at("11:43:00"), at("11:40:59")
	}
	if selected.TicketSource != "" {
		ticket = selected.TicketSource
	}
	build := func(lines []JournalLine, mutate func(i int, m map[string]any)) []byte {
		var b bytes.Buffer
		for i, l := range lines {
			when := base
			if c, ok := selected.CommandStarts[l.Command]; ok {
				when = at(c)
			}
			m := map[string]any{"command": l.Command, "kind": l.Kind, "target": l.Target, "time": when}
			if l.Target == ticketSourceMarker {
				m["target"] = ticket
			}
			for k, v := range l.Extra {
				m[k] = v
			}
			if mutate != nil {
				mutate(i, m)
			}
			line, err := toolJournalLine(m)
			if err != nil {
				line = canonical(m)
			}
			b.Write(line)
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
	if err != nil || j.TicketSource != ticket || j.Lines != 57 {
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
				m["time"] = earlier
			}
		}),
		"other day": build(ExpectedJournal(), func(i int, m map[string]any) { m["time"] = "2026-11-17T11:44:00Z" }),
		"ticket relative": build(ExpectedJournal(), func(i int, m map[string]any) {
			if m["kind"] == "removed" && m["command"] == "node-prepare" {
				m["target"] = "ticket"
			}
		}),
		"reordered":                          build(append(append([]JournalLine{}, ExpectedJournal()[1:2]...), append(ExpectedJournal()[:1:1], ExpectedJournal()[2:]...)...), nil),
		"no newline":                         bytes.TrimSuffix(raw, []byte("\n")),
		"other installation's route-account": build(otherRoute(), nil),
		"other ticket source": build(ExpectedJournal(), func(i int, m map[string]any) {
			if m["kind"] == "removed" && m["command"] == "node-prepare" {
				m["target"] = LabRoot + "/m3-install-00000000-20261119/node.ticket"
			}
		}),
	}
	// Byte form: the same lines, written other than the tool writes them.
	reform := func(edit func(line []byte) []byte) []byte {
		var b bytes.Buffer
		for i, line := range bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n")) {
			if i == 9 {
				line = edit(line)
			}
			b.Write(line)
			b.WriteByte('\n')
		}
		return b.Bytes()
	}
	cases["compact separators"] = reform(func(l []byte) []byte { return bytes.ReplaceAll(l, []byte(", "), []byte(",")) })
	cases["trailing space"] = reform(func(l []byte) []byte { return append(l, ' ') })
	cases["keys reordered"] = reform(func(l []byte) []byte {
		// {"command": …, "kind": …} -> {"kind": …, "command": …}
		parts := bytes.SplitN(bytes.TrimSuffix(bytes.TrimPrefix(l, []byte("{")), []byte("}")), []byte(", "), 2)
		return []byte("{" + string(parts[1]) + ", " + string(parts[0]) + "}")
	})
	cases["duplicate key"] = reform(func(l []byte) []byte {
		return append([]byte(`{"kind": "removed", `), l[1:]...)
	})
	cases["escaped character"] = reform(func(l []byte) []byte {
		k := ExpectedJournal()[9].Kind
		return bytes.Replace(l, []byte(`"kind": "`+k[:1]), []byte(`"kind": "\u00`+fmt.Sprintf("%x", k[0])), 1)
	})
	cases["integer as float"] = bytes.Replace(raw, []byte(`"uid": 61002}`), []byte(`"uid": 61002.0}`), 1)
	if len(selected.CommandStarts) != 0 {
		// Inside the installation window, outside its command's recorded run.
		cases["cp-prepare line before cp-prepare started"] = build(ExpectedJournal(), func(i int, m map[string]any) {
			if m["command"] == "cp-prepare" && m["kind"] == "account" {
				m["time"] = at(selected.CommandStarts["route-account"])
			}
		})
		// A middle command's upper bound: cp-start lines after node-prepare
		// started (node-prepare's own lines later still, so the order holds).
		cases["cp-start lines after node-prepare started"] = build(ExpectedJournal(), func(i int, m map[string]any) {
			if m["command"] == "cp-start" || m["command"] == "node-prepare" {
				m["time"] = at("11:44:50")
			}
		})
	}
	if outside != "" {
		cases["outside the installation window"] = build(ExpectedJournal(), func(i int, m map[string]any) {
			if i == 0 {
				m["time"] = outside
			}
		})
	}
	if selected.TicketSource == "" {
		delete(cases, "other ticket source")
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
	for _, a := range Accounts(cpAccount(0, 0)) {
		if !strings.Contains(b.String(), "userdel "+a.Name) {
			t.Fatalf("allowlist output omits account %s", a.Name)
		}
	}
}

func TestParseAccount(t *testing.T) {
	spec := cpAccount(labCPID, labCPID)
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
			`hostruntime.PrepareDelegatedCgroups(ctx, profile)`,
			`localhelper.ServeDelegatedFleet(ctx, cfg)`,
		},
		"../localhelper/server.go": {
			`hostruntime.NewDelegatedPersistentFleet(ctx, profile, *c.RuntimeCapacity)`,
		},
		"../hostruntime/fleet.go": {
			`newPersistentFleet(ctx, p, limits, PrepareDelegatedCgroups)`,
		},
		"../serviceinstall/plan.go":  {`const configRoot = "/etc/agents-cloud-services"`},
		"../serviceinstall/apply.go": {`helper["smoke_profile_file"] = configRoot + "/smoke-profile.json"`, `add(configRoot+"/smoke-profile.json", *p.SmokeProfile, maxJSON, 0600)`},
	} {
		text := read(t, file)
		for _, w := range r8LiveAll(want) {
			if !strings.Contains(text, w) {
				t.Fatalf("%s no longer contains %q: re-review the helper cgroup expectation", file, w)
			}
		}
	}
	if HelperSupervisorCgroup != "/system.slice/agents-cloud-helper.service/supervisor" || HelperSmokeProfile != "/etc/agents-cloud-services/smoke-profile.json" || HelperUnit != "agents-cloud-helper.service" {
		t.Fatal("helper delegation constants differ from the product")
	}
	units := read(t, "../serviceinstall/units.go")
	// Only the raw string literal of each unit: a comment between the
	// literals (INS-37 explains OOMPolicy next to "Delegate=") is not unit text.
	unitLiteral := func(name string) string {
		start := strings.Index(units, name+" := `")
		if start < 0 {
			t.Fatalf("units.go no longer declares %s as a raw string literal", name)
		}
		body := units[start+len(name+" := `"):]
		end := strings.Index(body, "`")
		if end < 0 {
			t.Fatalf("units.go: unterminated %s literal", name)
		}
		return body[:end]
	}
	node, helper := unitLiteral("node"), unitLiteral("helper")
	if strings.Contains(node, "Delegate") || !strings.Contains(node, "ProtectControlGroups=yes") || !strings.Contains(node, "User=61002") {
		t.Fatal("node unit could leave its unit cgroup")
	}
	if !strings.Contains(helper, "Delegate=cpu memory pids") || !strings.Contains(helper, "User=root") {
		t.Fatal("helper unit delegation differs")
	}
	cp := read(t, installUnit())
	if strings.Contains(cp, "Delegate") || !strings.Contains(cp, "ProtectControlGroups=yes") || !strings.Contains(cp, "User=agents-cloud-cp") {
		t.Fatal("control-plane unit could leave its unit cgroup")
	}
	acct := cpAccount(labCPID, labCPID)
	if ids := serviceIdentities(acct, true); ids[CPUnit].Cgroup != "/system.slice/"+CPUnit || ids[NodeUnit].Cgroup != "/system.slice/"+NodeUnit || ids[HelperUnit].Cgroup != HelperSupervisorCgroup {
		t.Fatal("only the helper may expect its delegated leaf")
	}
	if ids := serviceIdentities(acct, false); ids[HelperUnit].Cgroup != "/system.slice/"+HelperUnit {
		t.Fatal("an undelegated helper must expect its unit cgroup")
	}
}

// otherRoute is the expected journal with the other route-account shape: the
// /run/sshd line where this installation reloaded ssh, or the reverse.
func otherRoute() []JournalLine {
	orig := selected
	other := *orig
	other.SSHActive = !orig.SSHActive
	selected = &other
	defer func() { selected = orig }()
	return ExpectedJournal()
}
