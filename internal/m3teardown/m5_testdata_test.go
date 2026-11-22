package m3teardown

import (
	"encoding/json"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestM5InstallInputsAreFrozen binds the frozen G3 tool (the bytes W2 ran),
// handoff and delivery wrappers to the r4 installation and checks that the
// details r4 requires in the journal and receipts are what the frozen tool
// writes.
func TestM5InstallInputsAreFrozen(t *testing.T) {
	in := InstallM520261120
	read := func(name string) string {
		b, err := os.ReadFile("testdata/install-m5-20261121/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for name, want := range map[string]string{"m5_lab02_install.py": in.ToolSHA256, "test_m5_lab02_install.py": in.ToolTestSHA256,
		"checkpoint_transition_handoff.py": in.M5.HandoffToolSHA256, "checkpoint_transition_delivery.py": in.M5.DeliveryToolSHA256} {
		if got := digest([]byte(read(name))); got != want {
			t.Fatalf("%s: %s, installation binds %s", name, got, want)
		}
	}
	// The frozen copies are the committed pinned files, byte for byte, except
	// where the REV_S2 re-freeze (runbook step 7) re-pinned the live G3 tool
	// for release A2: there the live tool and its test may differ from the
	// frozen copies only inside their release-pin regions (the tool's
	// constants from PLACEHOLDER to GUEST_AGENT_SHA, values and comments only;
	// the test's pins section). Everything r4 checks below is read outside
	// those regions, so it holds for the live tool too, and a changed tool
	// still needs its own re-pin.
	for name, repo := range map[string]string{"m5_lab02_install.py": "../../scripts/lab/m5_lab02_install.py", "test_m5_lab02_install.py": "../../scripts/lab/test_m5_lab02_install.py",
		"checkpoint_transition_handoff.py": "../../scripts/lab/checkpoint_transition_handoff.py", "checkpoint_transition_delivery.py": "../../scripts/lab/checkpoint_transition_delivery.py"} {
		b, err := os.ReadFile(repo)
		if err != nil {
			t.Fatal(err)
		}
		live, frozen := string(b), read(name)
		if region := m5RepinRegions[name]; region.re != nil && live != frozen {
			l, lblock, lok := cutRegion(live, region.re)
			f, fblock, fok := cutRegion(frozen, region.re)
			if !lok || !fok {
				t.Fatalf("%s: the release-pin region is not exactly once in both the live and the frozen copy", name)
			}
			if region.valuesOnly && repinShape(lblock) != repinShape(fblock) {
				t.Fatalf("%s: the release-pin region changes more than pinned values and comments", name)
			}
			live, frozen = l, f
		}
		if live != frozen {
			t.Fatalf("%s: the frozen copy differs from %s (a changed tool needs its own re-pin, and r4 is bound to what ran)", name, repo)
		}
	}
	if (len(in.M5.Pending) != 0) != strings.Contains(read("README.md"), "M5Spec.Pending") {
		t.Fatal("the README must describe the pending values while any is pending")
	}
	// What r4 checks below is read outside the release-pin region, so the
	// live tool carries it byte for byte (the loop above).
	tool, _, ok := cutRegion(read("m5_lab02_install.py"), m5RepinRegions["m5_lab02_install.py"].re)
	if !ok {
		t.Fatal("frozen G3 tool: no single release-pin region")
	}
	for _, want := range []string{
		`journal('file', path, allocation='posix_fallocate', bytes=size)`,
		`journal('mkfs', LAB_IMAGE, label=FS_LABEL, options='-K -m reflink=1,crc=1')`,
		`journal('loop', LAB_IMAGE, note='losetup --find --show; device recorded in the next line')`,
		`journal('loop-device', device, backing=str(LAB_IMAGE))`,
		`journal('sysfs', discard, value='0', note='no trim may punch holes into the fully allocated image')`,
		`journal('mount', DATA, source=device, fstype='xfs', options='prjquota')`,
		`journal('chmod', DATA, mode='0700', owner='0:0', note='root of the fresh filesystem')`,
		`FS_LABEL = 'ac-m5-ws'`, `LAB_IMAGE_DIR = SHARED / 'lab-m5-workspace-fs'`, `DATA = SHARED / 'm5-desktop-runtime'`,
		`STATE = Path('/var/lib/agents-cloud-m5-install')`, `FWD_USER = 'ac-m5-forward'`, `CA_DIR = Path('/var/lib/agents-cloud-m5-ca')`,
		`SHARED_SOURCE = '/dev/vdb'`, `CHAIN_DISK_MIB = 25472`, `RETIREMENT_CONTRACT = 'current-qualified-helper-before-start-v1'`,
		`'historical_helper_path': '%s/releases/%s/node-agent' % (SERVICES_OPT, sha)`,
	} {
		if !strings.Contains(tool, want) {
			t.Fatalf("frozen G3 tool lacks %s", want)
		}
	}
	// The receipt keys r4 decodes strictly are exactly the keys the tool's
	// receipt() calls write (plus 'journal', which receipt() adds).
	keys := func(v any) []string {
		b, _ := json.Marshal(v)
		var m map[string]any
		json.Unmarshal(b, &m)
		out := []string{}
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	}
	for _, c := range []struct {
		fn   string
		keys []string
	}{{"data_fs", keys(m5DataFSReceipt{})}, {"node_prepare", keys(m5NodePrepare{})}} {
		i := strings.Index(tool, "def "+c.fn+"(")
		if i < 0 {
			t.Fatal(c.fn)
		}
		body := tool[i:]
		if j := strings.Index(body[1:], "\ndef "); j > 0 {
			body = body[:j+1]
		}
		for _, k := range c.keys {
			if k == "journal" {
				continue
			}
			if !regexp.MustCompile(`['(,\s]`+regexp.QuoteMeta(k)+`['=]`).MatchString(body) && !(c.fn == "data_fs" && map[string]bool{"loop_device": true, "mount_id": true, "super_options": true, "image": true, "image_bytes": true}[k]) {
				t.Errorf("%s receipt key %s not written by the frozen tool", c.fn, k)
			}
		}
	}
}

// m5RepinRegions: the only part of each re-pinned G3 file that may differ
// from its frozen copy (REV_S2 re-freeze, runbook step 7). In the tool the
// region may change only pinned values and comments (valuesOnly): a new
// statement there could rebind a constant r4 checks above the region.
var m5RepinRegions = map[string]struct {
	re         *regexp.Regexp
	valuesOnly bool
}{
	"m5_lab02_install.py":      {regexp.MustCompile(`(?ms)^PLACEHOLDER = '<pinned at merge>'\n.*?^GUEST_AGENT_SHA = [^\n]*\n`), true},
	"test_m5_lab02_install.py": {regexp.MustCompile(`(?ms)^# ---- pins -+\n.*?^# ---- capacity -+\n`), false},
}

// cutRegion removes the one match of re from s and returns it as block; ok
// is false unless it matches exactly once.
func cutRegion(s string, re *regexp.Regexp) (rest, block string, ok bool) {
	m := re.FindAllStringIndex(s, -1)
	if len(m) != 1 {
		return "", "", false
	}
	return s[:m[0][0]] + s[m[0][1]:], s[m[0][0]:m[0][1]], true
}

// m5RepinValue: the values a release re-pin changes, a 64-hex digest or an
// 8-digit revision prefix or day (the release version and directory name).
var m5RepinValue = regexp.MustCompile(`[0-9a-f]{64}|[0-9a-f]{8}`)

// repinShape is a release-pin block without its comments and blank lines,
// every pinned value replaced by one token: two blocks of the same shape
// assign the same names and keys in the same statements.
func repinShape(block string) string {
	var out []string
	for _, line := range strings.Split(block, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		if line = strings.TrimRight(line, " "); line != "" {
			out = append(out, m5RepinValue.ReplaceAllString(line, "<v>"))
		}
	}
	return strings.Join(out, "\n")
}
