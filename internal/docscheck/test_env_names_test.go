package docscheck

import (
	"bytes"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The test and development surface is Shapebox's (docs/design/rename-shapebox.md
// §4.6, rename slice R10; owner answers Q2 and Q3): the test, fixture and
// child-process environment variables are SHAPEBOX_* (SHAPEBOX_TEST_DATABASE_URL,
// SHAPEBOX_TEST_S3_*, SHAPEBOX_KNOWN_DEFECTS, SHAPEBOX_UPDATE_GOLDEN,
// SHAPEBOX_CHECKPOINT_TEST_PARENT, …: both old prefixes, AGENTS_CLOUD_ and
// AGENTS_, became SHAPEBOX_), the guarded test database is shapebox_test and
// the S3 contract buckets carry the marker shapebox-test-. Q3 means no dual
// names: a test that still read an old name would silently skip once CI and
// the contributors set only the new one, so the old names must not come back.
//
// TestTestEnvNamesAreShapebox reads every repository text file, the hosted CI
// workflow included, except the records of the past and the historical lab
// packages of §5 (testEnvSkipped). It refuses
//   - an AGENTS_<NAME> token (an environment variable or its prefix), except
//     the operator variables the on-host slice R8 renames (testEnvOperator);
//   - the database name agents_cloud_test, also inside a longer name;
//   - the bucket marker agents-cloud-test-.
//
// testEnvAllowed lists, by file, the exact old tokens a live file may keep,
// each with its reason: pinned lab tools, the lab hosts' own database and
// the owner's repository variable. Every listed token must still occur in its
// file, so the list only shrinks. testEnvRequired pins what the hosted CI
// workflow must set, so a renamed test cannot lose its setter unnoticed.
//
// The guard reads text, so it cannot see a name whose old prefix is itself
// built from pieces ("AGENTS" + "_CLOUD_X"); a name built after the prefix
// ("AGENTS_CLOUD_" + x) is refused by its prefix.
//
// A name may follow an escape sequence in a string literal ("PATH=/bin\nAGENTS_X=1"),
// where the letter of the escape would otherwise hide the start of the name.
var testEnvPatterns = []struct {
	name string
	re   *regexp.Regexp
	now  string
}{
	{"environment variable", regexp.MustCompile(`(?:^|[^A-Za-z0-9_]|\\[abfnrtv])(AGENTS_[A-Z0-9_]*)`), "SHAPEBOX_<NAME>"},
	{"test database", regexp.MustCompile(`(?:^|[^A-Za-z0-9_]|\\[abfnrtv])(agents_cloud_test[A-Za-z0-9_]*)`), "shapebox_test"},
	{"bucket marker", regexp.MustCompile(`(?:^|[^A-Za-z0-9_-]|\\[abfnrtv])(agents-cloud-test-)`), "shapebox-test-"},
}

// testEnvOperator are the operator variables of §4.4: rename slice R8 owns
// them and its own guard refuses them once they are renamed.
var testEnvOperator = regexp.MustCompile(`^AGENTS_(?:CLOUD_LOG_FORMAT|CLOUD_BACKUP_(?:ENTRY|NAME|SEALED|RECORD)|CONTROL_PLANE_IMAGE|POSTGRES_IMAGE|HTTPS_PORT|PLATFORM)$`)

var testEnvSkipped = []string{
	"docs/reports/", "docs/runbooks/m5-", "docs/design/rename-shapebox.md",
	"scripts/lab/teardown-", "scripts/lab/purge-", "scripts/lab/test_m5_", "scripts/release/verify-bootstrap.py",
	"internal/m5purge/", "internal/m3purge/", "internal/d03teardown/",
	"cmd/lab-m5-", "cmd/lab-m3-", "cmd/lab-d03-teardown/", "internal/legacylayout/",
	// This guard and the other rename guards name the old forms in their
	// patterns and planted cases.
	"internal/docscheck/test_env_names_test.go", "internal/docscheck/metric_names_test.go",
	"internal/docscheck/product_name_test.go", "internal/docscheck/wire_identifiers_test.go",
	"internal/docscheck/release_name_test.go", "internal/docscheck/cli_name_test.go",
	"internal/docscheck/onhost_names_test.go",
}

var testEnvAllowed = map[string]map[string]bool{
	// The owner's repository variable that routes CI to the self-hosted
	// runners. It lives in the repository settings, not in the tree, and the
	// runs-on expressions that read it are routing, outside this slice.
	".github/workflows/ci.yml": {"AGENTS_CLOUD_CI_PILOT_ENABLED": true},
	"docs/ci.md":               {"AGENTS_CLOUD_CI_PILOT_ENABLED": true},
	"docs/ci-lab-hetzner.md":   {"AGENTS_CLOUD_CI_PILOT_ENABLED": true},
	// Rows recording fixed findings and past runs quote the commands of their day.
	"docs/security/findings-register.md": {"AGENTS_CLOUD_KNOWN_DEFECTS": true, "AGENTS_CLOUD_NETNS_KERNEL_TEST": true, "AGENTS_CLOUD_TEST_S3_TLS": true, "agents-cloud-test-": true},
	// The lab hosts' disposable database is agents_cloud_test, named in their
	// protected postgres-test.env (lab infrastructure, §4.6), and the lab
	// harnesses below require exactly that name and read it from
	// AGENTS_CLOUD_TEST_DATABASE_URL. These runbooks describe those hosts.
	"docs/reboot-442922-installed-acceptance-plan.md": {"agents_cloud_test": true},
	"docs/runbooks/lw18-two-host-lab.md":              {"agents_cloud_test": true},
	"docs/runbooks/m3-installed-fault-matrix.md":      {"agents_cloud_test": true},
	"docs/runbooks/release-n-linux-100-cycle.md":      {"agents_cloud_test": true},
	"scripts/lab/service_split_smoke.py":              {"AGENTS_CLOUD_TEST_DATABASE_URL": true, "agents_cloud_test": true},
	"scripts/lab/installer_apply_smoke.py":            {"AGENTS_CLOUD_TEST_DATABASE_URL": true, "agents_cloud_test": true},
	"scripts/lab/node_enrollment_smoke.py":            {"AGENTS_CLOUD_TEST_DATABASE_URL": true, "agents_cloud_test": true},
	"scripts/lab/node_rotation_smoke.py":              {"AGENTS_CLOUD_TEST_DATABASE_URL": true, "agents_cloud_test": true},
	"scripts/lab/operation_events_smoke.py":           {"AGENTS_CLOUD_TEST_DATABASE_URL": true, "agents_cloud_test": true},
	"scripts/lab/managed_forwarding_reboot.py":        {"agents_cloud_test": true},
	"scripts/lab/file_stream_fault_fixture.py":        {"agents_cloud_test": true},
	"scripts/lab/test_file_stream_replay_fixture.py":  {"agents_cloud_test": true},
	// The retained lab02 schema backup reads that same lab database; its
	// fixture switch is named in the runbook's recorded command.
	"scripts/lab/retained_schema_backup.py":      {"agents_cloud_test": true},
	"scripts/lab/test_retained_schema_backup.py": {"AGENTS_SCHEMA_BACKUP_FIXTURE": true, "agents_cloud_test": true},
	"docs/runbooks/retained-schema-backup.md":    {"AGENTS_SCHEMA_BACKUP_FIXTURE": true, "agents_cloud_test": true},
	// d03-cp-observe/main.go and sec28-multi-cp-probe/main.go are pinned by
	// SHA-256 (docs/runbooks/failed-d03-witness-retirement.md,
	// docs/runbooks/lw6-hostile-guest-network.md); the unit test holds the
	// pinned tool's database check.
	"scripts/lab/d03-cp-observe/main.go":       {"agents_cloud_test": true},
	"scripts/lab/d03-cp-observe/main_test.go":  {"agents_cloud_test": true},
	"scripts/lab/sec28-multi-cp-probe/main.go": {"AGENTS_CLOUD_TEST_DATABASE_URL": true},
	// The M3 browser adapter (SHA-256 rows of docs/runbooks/m3-loopback-origin.md),
	// its executor and test, and the runbooks that set its variable.
	"scripts/lab/persistent_workflow_browser.mjs":         {"AGENTS_CLOUD_PLAYWRIGHT_MODULE": true},
	"scripts/lab/m3_browser_executor/executor.py":         {"AGENTS_CLOUD_PLAYWRIGHT_MODULE": true},
	"scripts/lab/m3_fm_t2_browser_test.mjs":               {"AGENTS_CLOUD_PLAYWRIGHT_MODULE": true},
	"docs/runbooks/linux-user-workflow.md":                {"AGENTS_CLOUD_PLAYWRIGHT_MODULE": true},
	"docs/runbooks/m3-persistent-workflow-preparation.md": {"AGENTS_CLOUD_PLAYWRIGHT_MODULE": true},
	// The M5 G7 real-systemd delivery harness and the suites it starts.
	"scripts/lab/run_m5_delivery_systemd.sh":                    {"AGENTS_M5_DELIVERY_SYSTEMD": true, "AGENTS_M5_SYSTEMD_MAJOR": true, "AGENTS_HANDOFF_TEST_CONTAINER": true, "AGENTS_STOPPED_DELIVERY_CONTAINER": true},
	"scripts/lab/test_checkpoint_transition_handoff_systemd.py": {"AGENTS_HANDOFF_TEST_CONTAINER": true},
	"scripts/lab/test_ordinary_recovery_delivery_systemd.py":    {"AGENTS_STOPPED_DELIVERY_CONTAINER": true},
	"docs/runbooks/checkpoint-transition-handoff.md":            {"AGENTS_HANDOFF_TEST_CONTAINER": true},
	// The lab host identity check (lab infrastructure, §4.6).
	"scripts/lab/test_lab_identity.py": {"AGENTS_CLOUD_LAB_UUID": true},
	// internal/m3teardown is a historical lab package (§5); its M5 R4/S5
	// published-store check names the variable of that run.
	"internal/m3teardown/m5_published_store_linux_test.go": {"AGENTS_CLOUD_R4_S5_PUBLISHED_STORE": true},
}

// testEnvRequired: the hosted CI workflow sets the new names (a test whose
// variable nobody sets skips without failing). Each setter must occur on at
// least the given number of lines that are not comments: the three PostgreSQL
// services (the postgres matrix, the cmd/shapebox loopback job and the CI
// acceptance job) and the two container jobs that pass the database URL, so
// one job cannot lose its setter while another still has it.
var testEnvRequired = map[string][]testEnvSetter{
	".github/workflows/ci.yml": {
		{"SHAPEBOX_CHECKPOINT_TEST_PARENT: /checkpoint-ci", 1},
		{"POSTGRES_DB: shapebox_test", 3},
		{"SHAPEBOX_TEST_DATABASE_URL: postgres://postgres:postgres@postgres:5432/shapebox_test?sslmode=disable", 2},
		{"-e SHAPEBOX_TEST_DATABASE_URL='postgres://postgres:postgres@127.0.0.1:5432/shapebox_test?sslmode=disable'", 1},
		{"--include='*_test.go' 'SHAPEBOX_TEST_DATABASE_URL'", 1},
	},
}

type testEnvSetter struct {
	text  string
	lines int
}

// testEnvSetterLines counts the lines of body that are not YAML or shell
// comments and hold text as a whole value: a longer name that only starts
// with it (shapebox_test2) does not count.
func testEnvSetterLines(body []byte, text string) int {
	n := 0
	for _, line := range bytes.Split(body, []byte("\n")) {
		i := bytes.Index(line, []byte(text))
		if i < 0 || bytes.HasPrefix(bytes.TrimSpace(line), []byte("#")) {
			continue
		}
		if rest := line[i+len(text):]; len(rest) == 0 || !testEnvNameByte.Match(rest[:1]) {
			n++
		}
	}
	return n
}

var testEnvNameByte = regexp.MustCompile(`[A-Za-z0-9_]`)

func checkTestEnvNames(files []wireFile) []string {
	var out []string
	seen := map[string]bool{}
	present := map[string]bool{}
	for _, f := range files {
		present[f.path] = true
		skip := false
		for _, p := range testEnvSkipped {
			skip = skip || strings.HasPrefix(f.path, p)
		}
		if skip {
			continue
		}
		for _, p := range testEnvPatterns {
			for _, m := range p.re.FindAllSubmatchIndex(f.body, -1) {
				tok := string(f.body[m[2]:m[3]])
				if p.name == "environment variable" && testEnvOperator.MatchString(tok) {
					continue
				}
				if testEnvAllowed[f.path][tok] {
					seen[f.path+"\x00"+tok] = true
					continue
				}
				line := 1 + bytes.Count(f.body[:m[2]], []byte("\n"))
				out = append(out, f.path+":"+strconv.Itoa(line)+": "+strconv.Quote(tok)+" is an old "+p.name+"; it is now "+p.now+" (rename slice R10)")
			}
		}
		for _, want := range testEnvRequired[f.path] {
			if got := testEnvSetterLines(f.body, want.text); got < want.lines {
				out = append(out, f.path+": must set "+strconv.Quote(want.text)+" on "+strconv.Itoa(want.lines)+" lines, found "+strconv.Itoa(got))
			}
		}
	}
	for file := range testEnvRequired {
		if !present[file] {
			out = append(out, file+": missing; it must set the test variables")
		}
	}
	for file, toks := range testEnvAllowed {
		for tok := range toks {
			if !seen[file+"\x00"+tok] {
				out = append(out, file+": allowed old name "+tok+" is gone; remove it from testEnvAllowed")
			}
		}
	}
	sort.Strings(out)
	return out
}

func TestTestEnvNamesAreShapebox(t *testing.T) {
	files := readWireFiles(t)
	if len(files) < 3000 {
		t.Fatalf("read only %d files; has the repository layout changed?", len(files))
	}
	if p := checkTestEnvNames(files); len(p) != 0 {
		t.Fatalf("old test environment, test database or bucket names (rename slice R10):\n%s", strings.Join(p, "\n"))
	}
}

// TestTestEnvNameGuardRefuses runs the guard over planted files.
func TestTestEnvNameGuardRefuses(t *testing.T) {
	var setters []string
	for _, s := range testEnvRequired[".github/workflows/ci.yml"] {
		for i := 0; i < s.lines; i++ {
			setters = append(setters, s.text)
		}
	}
	ciBody := strings.Join(setters, "\n") + "\nvars.AGENTS_CLOUD_CI_PILOT_ENABLED"
	ci := wireFile{".github/workflows/ci.yml", []byte(ciBody)}
	ciWith := func(old, new string) []byte { return []byte(strings.Replace(ciBody, old, new, 1)) }
	base := func(extra ...wireFile) []wireFile {
		files := []wireFile{ci}
		for file, toks := range testEnvAllowed {
			if file == ci.path {
				continue
			}
			var body []string
			for tok := range toks {
				body = append(body, "x "+tok+" y")
			}
			files = append(files, wireFile{file, []byte(strings.Join(body, "\n"))})
		}
		return append(files, extra...)
	}
	if p := checkTestEnvNames(base(
		wireFile{"internal/cprecovery/x_test.go", []byte(`os.Getenv("SHAPEBOX_TEST_DATABASE_URL") "shapebox_test" "shapebox-test-"`)},
		// Records, historical packages and the R8 operator names are out of scope.
		wireFile{"docs/reports/x-2026-11-20.md", []byte("AGENTS_CLOUD_TEST_DATABASE_URL=… agents_cloud_test")},
		wireFile{"internal/m3purge/x_test.go", []byte(`os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")`)},
		wireFile{"scripts/lab/test_m5_x.py", []byte(`os.environ['AGENTS_CLOUD_G4_REAL_XFS']`)},
		wireFile{"internal/telemetry/logging.go", []byte(`os.Getenv("AGENTS_CLOUD_LOG_FORMAT") "AGENTS_CLOUD_BACKUP_NAME" AGENTS_PLATFORM`)},
		// Identifiers that only contain the old forms.
		wireFile{"internal/x/x.go", []byte(`CODEX_AGENTS_X my_agents_cloud_test x-agents-cloud-test-y .agents-cloud-test`)},
	)); len(p) != 0 {
		t.Fatalf("a new, skipped, operator or embedded name was refused: %v", p)
	}
	for name, c := range map[string]struct {
		files []wireFile
		want  string
	}{
		"test database url":   {base(wireFile{"internal/machines/x_test.go", []byte(`os.Getenv("AGENTS_CLOUD_TEST_DATABASE_URL")`)}), `"AGENTS_CLOUD_TEST_DATABASE_URL" is an old environment variable`},
		"known defects":       {base(wireFile{"internal/hostpath/hostpathtest/ancestors_linux.go", []byte(`os.Getenv("AGENTS_CLOUD_KNOWN_DEFECTS") != "fail"`)}), "AGENTS_CLOUD_KNOWN_DEFECTS"},
		"short prefix":        {base(wireFile{"internal/hostruntime/x_test.go", []byte(`os.Getenv("AGENTS_CHECKPOINT_TEST_PARENT")`)}), "AGENTS_CHECKPOINT_TEST_PARENT"},
		"built prefix":        {base(wireFile{"internal/hostruntime/x_test.go", []byte(`"AGENTS_CLOUD_ALLOCATION_RESET_" + k`)}), "AGENTS_CLOUD_ALLOCATION_RESET_"},
		"bare prefix":         {base(wireFile{"internal/hostruntime/x_test.go", []byte(`os.Getenv("AGENTS_" + k)`)}), `"AGENTS_" is an old environment variable`},
		"backup lookalike":    {base(wireFile{"internal/cprecovery/x_test.go", []byte(`os.Getenv("AGENTS_CLOUD_BACKUP_TEST_DIR")`)}), "AGENTS_CLOUD_BACKUP_TEST_DIR"},
		"operator lookalike":  {base(wireFile{"internal/telemetry/x_test.go", []byte(`os.Getenv("AGENTS_CLOUD_LOG_FORMAT_TEST")`)}), "AGENTS_CLOUD_LOG_FORMAT_TEST"},
		"shell":               {base(wireFile{"scripts/ci/x.sh", []byte(`exec env AGENTS_CLOUD_TRANSITION_GUARD_KERNEL_TEST=1 go test`)}), "AGENTS_CLOUD_TRANSITION_GUARD_KERNEL_TEST"},
		"doc prefix":          {base(wireFile{"docs/operator/x.md", []byte("the `AGENTS_CLOUD_TEST_S3_*` endpoint")}), "AGENTS_CLOUD_TEST_S3_"},
		"lab tool":            {base(wireFile{"scripts/lab/new_tool.py", []byte(`os.environ['AGENTS_CLOUD_TEST_DATABASE_URL']`)}), "scripts/lab/new_tool.py:1"},
		"workflow":            {base(wireFile{ci.path, append(append([]byte{}, ci.body...), "\n      AGENTS_CLOUD_TEST_S3_STORAGE_FULL: 1"...)}), ".github/workflows/ci.yml:10"},
		"one job loses it":    {append([]wireFile{{ci.path, ciWith("SHAPEBOX_TEST_DATABASE_URL: postgres://", "OTHER_DATABASE_URL: postgres://")}}, base()[1:]...), "on 2 lines, found 1"},
		"one service loses":   {append([]wireFile{{ci.path, ciWith("POSTGRES_DB: shapebox_test", "POSTGRES_DB: other")}}, base()[1:]...), "on 3 lines, found 2"},
		"longer database":     {append([]wireFile{{ci.path, ciWith("POSTGRES_DB: shapebox_test", "POSTGRES_DB: shapebox_test2")}}, base()[1:]...), "on 3 lines, found 2"},
		"commented setter":    {append([]wireFile{{ci.path, ciWith("SHAPEBOX_CHECKPOINT_TEST_PARENT: /checkpoint-ci", "  # SHAPEBOX_CHECKPOINT_TEST_PARENT: /checkpoint-ci")}}, base()[1:]...), "on 1 lines, found 0"},
		"escaped newline":     {base(wireFile{"internal/serviceinstall/x_test.go", []byte(`"PATH=/bin\nAGENTS_CLOUD_TEST_DATABASE_URL=x"`)}), `"AGENTS_CLOUD_TEST_DATABASE_URL" is an old environment variable`},
		"escaped tab":         {base(wireFile{"internal/serviceinstall/x_test.go", []byte(`"x\tagents_cloud_test\tagents-cloud-test-"`)}), "old bucket marker"},
		"workflow setter":     {append([]wireFile{{ci.path, []byte("vars.AGENTS_CLOUD_CI_PILOT_ENABLED\nPOSTGRES_DB: agents_cloud_test")}}, base()[1:]...), "must set"},
		"workflow missing":    {base()[1:], "ci.yml: missing"},
		"database":            {base(wireFile{"cmd/shapebox/x_test.go", []byte(`c.Database != "agents_cloud_test"`)}), `"agents_cloud_test" is an old test database`},
		"database url":        {base(wireFile{"docs/development.md", []byte("postgres://127.0.0.1/agents_cloud_test?sslmode=disable")}), "old test database"},
		"database anchor":     {base(wireFile{"docs/runbooks/x.md", []byte("(s3.md#tls-mode-agents_cloud_test_s3_tls1)")}), "agents_cloud_test_s3_tls1"},
		"bucket marker":       {base(wireFile{"internal/snapshotstore/x_test.go", []byte(`contractBucketMarker = "agents-cloud-test-"`)}), "old bucket marker"},
		"allowed elsewhere":   {base(wireFile{"scripts/lab/x.py", []byte(`'AGENTS_CLOUD_PLAYWRIGHT_MODULE'`)}), "scripts/lab/x.py:1"},
		"allowed other token": {base(wireFile{"docs/ci.md", []byte("AGENTS_CLOUD_CI_PILOT_ENABLED AGENTS_CLOUD_TEST_POSTGRES_BIN")}), "docs/ci.md:1"},
		"stale allowlist":     {[]wireFile{ci, {"docs/ci.md", []byte("x")}}, "is gone"},
	} {
		if p := checkTestEnvNames(c.files); len(p) == 0 || !strings.Contains(strings.Join(p, "\n"), c.want) {
			t.Errorf("%s: got %v, want a refusal containing %q", name, p, c.want)
		}
	}
}
