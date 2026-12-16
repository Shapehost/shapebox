package serviceinstall

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeclient"
)

// CKP-02 slice T0 (docs/design/failed-installation-teardown.md §6): the facts
// the teardown planner's attribution rests on. Each test fails when the cited
// installer code changes in a way that would invalidate the planner.

func applyFuncBody(t *testing.T, file, name string) (*token.FileSet, *ast.FuncDecl, []byte) {
	t.Helper()
	src, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	fs := token.NewFileSet()
	f, err := parser.ParseFile(fs, file, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		if fn, ok := d.(*ast.FuncDecl); ok && fn.Name.Name == name {
			return fs, fn, src
		}
	}
	t.Fatalf("%s not found in %s", name, file)
	return nil, nil, nil
}

// callOffsets returns the source offsets of every call in fn whose printed
// form contains needle, in order.
func callOffsets(fs *token.FileSet, fn *ast.FuncDecl, src []byte, needle string) []int {
	var out []int
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		text := string(src[fs.Position(c.Pos()).Offset:fs.Position(c.End()).Offset])
		if strings.Contains(text, needle) {
			out = append(out, fs.Position(c.Pos()).Offset)
		}
		return true
	})
	return out
}

func first(t *testing.T, offsets []int, what string) int {
	t.Helper()
	if len(offsets) == 0 {
		t.Fatalf("Apply no longer contains %s", what)
	}
	return offsets[0]
}

// TestTeardownFactIntentBeforeFilesCompleteAfterHealth pins §1.2: the intent
// holds only the digest and the account IDs; Apply writes it before the first
// installation directory or file; file identities reach disk only in
// complete.json, after daemon-reload, start and health.
func TestTeardownFactIntentBeforeFilesCompleteAfterHealth(t *testing.T) {
	p := fixturePlan()
	want := `{"version":1,"plan_sha256":"` + p.Digest + `","uid":61002,"gid":61002}`
	if got := string(installIntentBytes(p)); got != want {
		t.Fatalf("intent.json bytes changed: %s", got)
	}
	if DecodeInstallIntent(p, installIntentBytes(p)) != nil {
		t.Fatal("teardown decoder refuses the installer's own intent")
	}
	fs, fn, src := applyFuncBody(t, "apply.go", "Apply")
	intent := first(t, callOffsets(fs, fn, src, `"intent.json"`), "the intent write")
	dirs := first(t, callOffsets(fs, fn, src, "mkdirOwned(dir.path"), "the directory loop")
	files := first(t, callOffsets(fs, fn, src, "writeInstalledFiles("), "the file writes")
	start := first(t, callOffsets(fs, fn, src, `runSystemctl(ctx, "start", helperUnitName)`), "the helper start")
	health := first(t, callOffsets(fs, fn, src, "healthy(ctx, p, journal)"), "the health check")
	complete := first(t, callOffsets(fs, fn, src, `"complete.json"`), "the completion write")
	if !(intent < dirs && dirs < files && files < start && start < health && health < complete) {
		t.Fatalf("order changed: intent %d dirs %d files %d start %d health %d complete %d", intent, dirs, files, start, health, complete)
	}
	if n := len(callOffsets(fs, fn, src, "exclusive(")); n != 2 {
		t.Fatalf("Apply writes %d journal records; the planner expects intent and completion only", n)
	}
}

// TestTeardownFactSecretsRecordedWithoutHash pins §1.2: the ticket and the
// publication credentials are the only files recorded with noHash, and a
// record of either that carries a hash is refused.
func TestTeardownFactSecretsRecordedWithoutHash(t *testing.T) {
	p := publicationPlanFixtureForTeardown(t)
	var secret []string
	for _, f := range publicationFiles(p.Publication, []byte("x")) {
		if f.ticket {
			secret = append(secret, f.path)
		}
	}
	// Check the constructor at its actual use site. Inline inputs must
	// explicitly opt into hashing, including after any literal refactor.
	fs, fn, src := applyFuncBody(t, "apply.go", "inputs")
	if len(callOffsets(fs, fn, src, "publicationInputFiles(p.Publication)")) != 1 {
		t.Fatal("publication input path changed")
	}
	if runtimeTrustFile([]byte("x")).ticket {
		t.Fatal("runtime trust must be hashed")
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "enrollmentTicketInput" {
				if string(src[fs.Position(call.Pos()).Offset:fs.Position(call.End()).Offset]) != "enrollmentTicketInput(ticket)" {
					t.Fatal("enrollment ticket input changed")
				}
				if f := enrollmentTicketInput([]byte("x")); f.ticket {
					secret = append(secret, f.path)
				}
			}
		}
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		id, ok := lit.Type.(*ast.Ident)
		if !ok || id.Name != "inputFile" {
			return true
		}
		if len(lit.Elts) != 4 {
			t.Fatal("unexpected inline inputFile shape")
		}
		flag, ok := lit.Elts[3].(*ast.Ident)
		if !ok || flag.Name != "false" {
			t.Fatal("unreviewed inline secret input")
		}
		return true
	})
	fs, fn, src = applyFuncBody(t, "apply.go", "writeInstalledFiles")
	if len(callOffsets(fs, fn, src, "recordPath(")) != 1 || len(callOffsets(fs, fn, src, "recordPath(f.path, f.mode, f.ticket)")) != 1 {
		t.Fatal("installer receipt must honor the input secret flag")
	}
	sort.Strings(secret)
	if strings.Join(secret, ",") != configRoot+"/publication-credentials.json,"+configRoot+"/ticket" {
		t.Fatalf("noHash files changed: %q", secret)
	}
	var layoutSecrets []string
	for _, f := range TeardownLayoutOf(p).Files {
		if f.Secret {
			layoutSecrets = append(layoutSecrets, f.Path)
			if f.SHA256 != "" {
				t.Fatal("teardown layout carries a hash for a secret", f.Path)
			}
		}
	}
	if strings.Join(layoutSecrets, ",") != configRoot+"/publication-credentials.json,"+configRoot+"/ticket" {
		t.Fatalf("teardown layout secrets %q", layoutSecrets)
	}
	for _, path := range layoutSecrets {
		if validateFileRecord(p, record{Path: path, Mode: 0600, SHA256: strings.Repeat("a", 64)}) == nil {
			t.Fatal("record of a secret with a hash accepted", path)
		}
		if validateFileRecord(p, record{Path: path, Mode: 0600}) != nil {
			t.Fatal("record of a secret without hash refused", path)
		}
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "ticket")
	if err := os.WriteFile(path, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if r, err := recordPath(path, 0600, true); err == nil && r.SHA256 != "" {
		t.Fatal("noHash record carries a hash")
	}
}

func publicationPlanFixtureForTeardown(t *testing.T) Plan {
	t.Helper()
	p := fixturePlan()
	p.Publication = &PublicationPlan{}
	return p
}

// TestTeardownLayoutAgreesWithReplay pins the plan-derived path set (§1.2):
// the teardown layout lists exactly the files replay expects, each with the
// mode and hash replay accepts, and exactly the directories Apply creates.
func TestTeardownLayoutAgreesWithReplay(t *testing.T) {
	for name, p := range map[string]Plan{"minimal": fixturePlan(), "m5": m5DeliveryUnitPlan(), "publication": publicationPlanFixtureForTeardown(t)} {
		t.Run(name, func(t *testing.T) {
			l := TeardownLayoutOf(p)
			expected := expectedInstalledFiles(p)
			if len(l.Files) != len(expected) {
				t.Fatal("layout file count differs from replay", len(l.Files), len(expected))
			}
			for _, f := range l.Files {
				if !expected[f.Path] {
					t.Fatal("layout lists a path replay does not expect", f.Path)
				}
				r := record{Path: f.Path, Mode: f.Mode, SHA256: f.SHA256}
				if f.Derived {
					r.SHA256 = strings.Repeat("a", 64)
				}
				if f.Secret != (f.SHA256 == "" && !f.Derived) {
					t.Fatal("only secrets may lack a plan-fixed hash", f.Path)
				}
				if err := validateFileRecord(p, r); err != nil {
					t.Fatal("replay refuses the layout's own record", f.Path, err)
				}
				r.Mode ^= 0100
				if validateFileRecord(p, r) == nil {
					t.Fatal("replay accepts another mode", f.Path)
				}
			}
			var dirs []string
			for _, d := range installDirectories(p) {
				dirs = append(dirs, d.path+":"+strconv.FormatUint(uint64(d.mode), 8))
			}
			want := []string{releaseRoot + ":755", releaseRoot + "/releases:755", releaseRoot + "/releases/" + p.Agent.SHA256 + ":755", configRoot + ":700", p.Config.Installer.DataDir + "/service-agent:700", "/var/lib/shapebox-node:700"}
			if !reflect.DeepEqual(dirs, want) {
				t.Fatalf("Apply's directory set changed: %q", dirs)
			}
			if len(l.Directories) != len(want) || l.Directories[4].UID != UID || l.Directories[0].UID != 0 {
				t.Fatal("layout directory owners differ from Apply")
			}
		})
	}
}

// TestTeardownFactTeardownJournalDoesNotBlockApply pins §3.4 step 2: a
// DATA/service-teardown directory is not an installation path, so a finished
// teardown leaves the host installable.
func TestTeardownFactTeardownJournalDoesNotBlockApply(t *testing.T) {
	p := fixturePlan()
	teardown := filepath.Join(p.Config.Installer.DataDir, "service-teardown")
	for _, path := range existingInstallationPaths(p) {
		if path == teardown || strings.HasPrefix(path, teardown+"/") || strings.HasPrefix(teardown, path+"/") {
			t.Fatal("service-teardown blocks a fresh install", path)
		}
	}
	fs, fn, src := applyFuncBody(t, "apply.go", "Apply")
	if n := len(callOffsets(fs, fn, src, "existingInstallationPaths(p)")); n != 1 {
		t.Fatal("Apply no longer refuses through existingInstallationPaths", n)
	}
	if n := len(callOffsets(fs, fn, src, `"service-teardown"`)); n != 0 {
		t.Fatal("Apply names service-teardown")
	}
}

// TestTeardownReinstallPathsMatchApply pins the path set the teardown tests
// check after apply (TeardownReinstallPaths) to what Apply actually refuses
// or replays on: the journal Lstat, existingInstallationPaths, and with
// forwarding the network unit and journal.
func TestTeardownReinstallPathsMatchApply(t *testing.T) {
	p := fixturePlan()
	got := TeardownReinstallPaths(p)
	want := append([]string{filepath.Join(p.Config.Installer.DataDir, "service-install")}, existingInstallationPaths(p)...)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reinstall paths %q, want %q", got, want)
	}
	fs, fn, src := applyFuncBody(t, "apply.go", "Apply")
	for _, needle := range []string{`filepath.Join(p.Config.Installer.DataDir, "service-install")`, "existingInstallationPaths(p)", "replay(ctx, p, journal, state)"} {
		if len(callOffsets(fs, fn, src, needle)) == 0 {
			t.Fatal("Apply no longer checks", needle)
		}
	}
	p.Forwarding = &ForwardingPlan{}
	got = TeardownReinstallPaths(p)
	if got[len(got)-2] != unitPath(networkUnitName) || got[len(got)-1] != filepath.Join(p.Config.Installer.DataDir, "service-network") {
		t.Fatal("forwarding paths missing", got)
	}
	if n := len(callOffsets(fs, fn, src, `filepath.Join(p.Config.Installer.DataDir, "service-network")`)); n == 0 {
		t.Fatal("Apply no longer refuses a foreign service-network journal")
	}
}

// TestTeardownFactUnitsKeepDefaultKillMode pins §1.3 and §5.2: neither unit
// sets KillMode, so a stop kills every process of the unit's cgroup; the
// helper's /run directory is systemd's RuntimeDirectory; both units restart on
// failure, so a failed install can be in back-off (reset-failed step).
func TestTeardownFactUnitsKeepDefaultKillMode(t *testing.T) {
	for _, p := range []Plan{fixturePlan(), m5DeliveryUnitPlan()} {
		node, helper := renderUnits(p)
		for _, unit := range []string{node, helper} {
			if strings.Contains(unit, "KillMode=") {
				t.Fatal("unit sets KillMode")
			}
			if !strings.Contains(unit, "\nRestart=on-failure\n") {
				t.Fatal("unit restart policy changed")
			}
		}
		if !strings.Contains(helper, "\nRuntimeDirectory=shapebox-helper\n") {
			t.Fatal("helper runtime directory is no longer systemd-managed")
		}
		if strings.Contains(node, "RuntimeDirectory=") {
			t.Fatal("node unit gained a runtime directory")
		}
		for _, unit := range []string{node, helper} {
			if !strings.Contains(unit, "\n[Install]\nWantedBy=multi-user.target\n") {
				t.Fatal("enablement target changed; the planner looks only in multi-user.target.wants")
			}
		}
	}
	if strings.Contains(networkUnit(fixturePlan()), "[Install]") {
		t.Fatal("network unit gained an [Install] section")
	}
}

// TestTeardownFactBootSource pins §5.3: the persistent start intent records
// no host boot, so a teardown cannot take the boot from it; the prepared
// ownership record and the per-boot forwarding journal do record one.
func TestTeardownFactBootSource(t *testing.T) {
	fields := func(v any) map[string]string {
		out := map[string]string{}
		ty := reflect.TypeOf(v)
		for i := 0; i < ty.NumField(); i++ {
			out[ty.Field(i).Name] = ty.Field(i).Tag.Get("json")
		}
		return out
	}
	for name := range fields(hostruntime.PersistentStatus{}) {
		if strings.Contains(strings.ToLower(name), "boot") && name != "GuestBootID" {
			t.Fatal("start intent gained a boot field; revisit the §5.3 boot source", name)
		}
	}
	if fields(hostruntime.PersistentOwnership{})["BootID"] != "boot_id" {
		t.Fatal("prepared ownership record no longer records the host boot")
	}
	if fields(ForwardingSnapshot{})["BootID"] != "boot_id" {
		t.Fatal("forwarding journal no longer records the boot")
	}
}

// TestTeardownFactAccountOnlyVerified pins §1.1: the installer never creates,
// modifies or deletes the shapebox account; it only verifies it.
func TestTeardownFactAccountOnlyVerified(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, tool := range []string{"useradd", "groupadd", "adduser", "addgroup", "userdel", "groupdel", "usermod", "groupmod", "deluser", "delgroup"} {
			if strings.Contains(string(src), tool) {
				t.Fatalf("%s names %s", file, tool)
			}
		}
		if strings.Contains(string(src), "multi-user.target.wants") && file != "teardown_view.go" {
			t.Fatalf("%s now records enablement links; the planner attributes them by plan only", file)
		}
	}
	if _, err := parseAccount("shapebox:x:61002:61002::/nonexistent:/usr/sbin/nologin", "shapebox:x:61002:", "shapebox 61002"); err != nil {
		t.Fatal(err)
	}
}

// TestTeardownDecodersMatchReplay: the teardown decoders accept exactly what
// replay accepts structurally, and name a foreign plan with a typed error.
func TestTeardownDecodersMatchReplay(t *testing.T) {
	p := fixturePlan()
	other := fixturePlan()
	other.Config.Installer.EnableService = true
	other = SealPlan(other)
	if other.Digest == p.Digest {
		t.Fatal("seal did not change digest")
	}
	if err := ValidatePlan(SealPlan(fixturePlan())); err != nil {
		t.Fatal("seal broke a valid plan", err)
	}
	if DecodeInstallIntent(other, installIntentBytes(p)) != ErrTeardownPlanMismatch {
		t.Fatal("foreign intent not typed")
	}
	for _, bad := range []string{`{"version":1}`, `{"version":2,"plan_sha256":"` + p.Digest + `","uid":61002,"gid":61002}`, `{"version":1,"plan_sha256":"` + p.Digest + `","uid":0,"gid":61002}`, string(installIntentBytes(p)) + `{}`, `{"version":1,"plan_sha256":"` + p.Digest + `","uid":61002,"gid":61002,"files":[]}`} {
		if DecodeInstallIntent(p, []byte(bad)) == nil {
			t.Fatal("accepted tampered intent", bad)
		}
	}
	done := completion{Version: 1, PlanDigest: p.Digest, State: record{Path: p.Config.Installer.DataDir + "/service-agent", Mode: 0700, UID: UID, GID: GID}, MountTarget: record{Path: "/var/lib/shapebox-node", Mode: 0700}}
	for _, f := range TeardownLayoutOf(p).Files {
		r := record{Path: f.Path, Mode: f.Mode, SHA256: f.SHA256}
		if f.Derived {
			r.SHA256 = strings.Repeat("a", 64)
		}
		done.Files = append(done.Files, r)
	}
	b := mustJSON(t, done)
	if _, err := DecodeInstallCompletion(p, b); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeInstallCompletion(other, b); err != ErrTeardownPlanMismatch {
		t.Fatal("foreign completion not typed", err)
	}
	extra := done
	extra.Files = append(append([]record(nil), done.Files...), record{Path: configRoot + "/extra", Mode: 0600, SHA256: strings.Repeat("a", 64)})
	short := done
	short.Files = done.Files[1:]
	state := done
	state.State.UID = 0
	mode := done
	mode.Files = append([]record(nil), done.Files...)
	mode.Files[0].Mode = 0777
	hashed := done
	hashed.Files = append([]record(nil), done.Files...)
	for i := range hashed.Files {
		if hashed.Files[i].Path == configRoot+"/ticket" {
			hashed.Files[i].SHA256 = strings.Repeat("a", 64)
		}
	}
	for _, bad := range []completion{extra, short, state, mode, hashed} {
		if _, err := DecodeInstallCompletion(p, mustJSON(t, bad)); err == nil {
			t.Fatal("accepted tampered completion")
		}
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestTeardownFactInstalledConfigPaths pins the installed paths Apply writes
// into preflight.json and node.json. The planner re-derives both files with
// the same helpers, so this is what keeps the derivation equal to the
// installed node's real configuration.
func TestTeardownFactInstalledConfigPaths(t *testing.T) {
	p := fixturePlan()
	other := installer.Artifact{Kind: "helper", SHA256: strings.Repeat("c", 64), Path: "/srv/helper"}
	b, err := installedPreflight(p, installer.Config{Artifacts: []installer.Artifact{other, {Kind: "node-agent", SHA256: p.Agent.SHA256, Path: "/srv/node-agent"}}, NodeConfigFile: "/srv/node.json"})
	if err != nil {
		t.Fatal(err)
	}
	var preflight installer.Config
	if err = json.Unmarshal(b, &preflight); err != nil {
		t.Fatal(err)
	}
	if preflight.NodeConfigFile != configRoot+"/node.json" || preflight.Artifacts[1].Path != releaseRoot+"/releases/"+p.Agent.SHA256+"/node-agent" || preflight.Artifacts[0].Path != "/srv/helper" {
		t.Fatalf("installed preflight paths changed: %+v", preflight)
	}
	if _, err = installedPreflight(p, installer.Config{Artifacts: []installer.Artifact{{Kind: "node-agent", SHA256: strings.Repeat("d", 64)}}}); err == nil {
		t.Fatal("a different helper node-agent pin was accepted")
	}
	var nc nodeclient.Config
	if err = json.Unmarshal(installedNodeConfig(p, nodeclient.Config{StateDirectory: "/srv/state"}), &nc); err != nil {
		t.Fatal(err)
	}
	prefix := "/run/credentials/shapebox-node.service/"
	if nc.ServerCAFile != prefix+"server-ca.pem" || nc.NodeCAFile != prefix+"node-ca.pem" || nc.TicketFile != prefix+"ticket" || nc.StateDirectory != "/var/lib/shapebox-node" || nc.HelperSocket != "/run/shapebox-helper/helper.sock" {
		t.Fatalf("installed node config paths changed: %+v", nc)
	}
}

func TestInstallIntentRequiresWriterBytes(t *testing.T) {
	p := fixturePlan()
	raw := string(installIntentBytes(p))
	for name, changed := range map[string]string{
		"duplicate uid":    strings.Replace(raw, `"uid":`, `"uid":0,"uid":`, 1),
		"duplicate digest": strings.Replace(raw, `"plan_sha256":`, `"plan_sha256":"`+strings.Repeat("a", 64)+`","plan_sha256":`, 1),
		"case alias":       strings.Replace(raw, `"version"`, `"Version"`, 1),
		"newline":          raw + "\n",
		"field order":      strings.Replace(raw, `"uid":61002,"gid":61002`, `"gid":61002,"uid":61002`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if err := DecodeInstallIntent(p, []byte(changed)); err != ErrRecoveryRequired {
				t.Fatalf("changed intent: %v", err)
			}
		})
	}
}
