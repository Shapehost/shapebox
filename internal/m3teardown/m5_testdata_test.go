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
	// constants from PLACEHOLDER to GUEST_AGENT_SHA, the test's pins section).
	// Everything r4 checks below is outside those regions, so it holds for
	// the live tool too, and a changed tool still needs its own re-pin.
	for name, repo := range map[string]string{"m5_lab02_install.py": "../../scripts/lab/m5_lab02_install.py", "test_m5_lab02_install.py": "../../scripts/lab/test_m5_lab02_install.py",
		"checkpoint_transition_handoff.py": "../../scripts/lab/checkpoint_transition_handoff.py", "checkpoint_transition_delivery.py": "../../scripts/lab/checkpoint_transition_delivery.py"} {
		b, err := os.ReadFile(repo)
		if err != nil {
			t.Fatal(err)
		}
		live, frozen := string(b), read(name)
		if region := m5RepinRegions[name]; region != nil && live != frozen {
			l, lok := cutRegion(live, region)
			f, fok := cutRegion(frozen, region)
			if !lok || !fok {
				t.Fatalf("%s: the release-pin region is not exactly once in both the live and the frozen copy", name)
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
	tool := read("m5_lab02_install.py")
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
// from its frozen copy (REV_S2 re-freeze, runbook step 7).
var m5RepinRegions = map[string]*regexp.Regexp{
	"m5_lab02_install.py":      regexp.MustCompile(`(?ms)^PLACEHOLDER = '<pinned at merge>'\n.*?^GUEST_AGENT_SHA = [^\n]*\n`),
	"test_m5_lab02_install.py": regexp.MustCompile(`(?ms)^# ---- pins -+\n.*?^# ---- capacity -+\n`),
}

// cutRegion removes the one match of re from s; ok is false unless it matches exactly once.
func cutRegion(s string, re *regexp.Regexp) (string, bool) {
	m := re.FindAllStringIndex(s, -1)
	if len(m) != 1 {
		return "", false
	}
	return s[:m[0][0]] + s[m[0][1]:], true
}
