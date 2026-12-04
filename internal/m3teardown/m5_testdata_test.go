package m3teardown

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// m5FrozenInputs maps each M5 installation to the directory under testdata
// that freezes the tool bytes it ran with: the first install (W2, release A),
// the W2′ reinstall (release A2, REV_S2 re-freeze step 9), the W2″
// reinstall (release A3, REV_S3 step 9) and the W2‴ reinstall (release A4,
// REV_S4 step 9).
var m5FrozenInputs = map[*Installation]string{
	InstallM520261120: "testdata/install-m5-20261121",
	InstallM520261122: "testdata/install-m5-20261122",
	InstallM520261127: "testdata/install-m5-20261127",
	InstallM520261130: "testdata/install-m5-20261130",
}

// m5FrozenHistory chains the frozen copies, oldest first: each copy may
// differ from the next only inside the release-pin regions and, between the
// W2′ and W2″ copies, by the two REV_S3 rewrites of the test
// (m5REVS3Rewrites). The last one is CurrentM5's.
var m5FrozenHistory = []*Installation{InstallM520261120, InstallM520261122, InstallM520261127, InstallM520261130}

// m5FrozenRewrites are the rewrites outside the release-pin regions allowed
// from the copy of installation `from` to the next one in m5FrozenHistory.
var m5FrozenRewrites = map[*Installation]map[string][]struct{ frozen, live string }{
	InstallM520261122: m5REVS3Rewrites,
}

// m5FrozenFiles are the frozen files and their live paths.
var m5FrozenFiles = map[string]string{
	"m5_lab02_install.py":               "../../scripts/lab/m5_lab02_install.py",
	"test_m5_lab02_install.py":          "../../scripts/lab/test_m5_lab02_install.py",
	"checkpoint_transition_handoff.py":  "../../scripts/lab/checkpoint_transition_handoff.py",
	"checkpoint_transition_delivery.py": "../../scripts/lab/checkpoint_transition_delivery.py",
}

// TestM5InstallInputsAreFrozen binds each M5 installation's frozen G3 tool
// (the bytes its D ran), handoff tool and delivery wrapper to its r4
// Installation. It requires the live files to equal the bound installation's
// (CurrentM5's, the W2‴ install's) copies byte for byte, except inside the
// release-pin regions while the REV_S5 re-pin (runbook step 6b, release A5)
// runs ahead of the REV_S5 step 9 that moves CurrentM5. It checks that the
// details r4 requires in the journal and receipts are what the frozen tool
// writes.
//
// The earlier copies are history, each bound to its own installation
// (m5FrozenHistory). The first install's may differ from the W2′ copies only
// where the REV_S2 re-freeze (runbook step 7) re-pinned the G3 tool for
// release A2: inside the release-pin regions. The W2′ copies may differ from
// the W2″ copies only where REV_S3 step 6b re-pinned it for release A3:
// inside the release-pin regions, and in the test by exactly the two
// m5REVS3Rewrites. The W2″ copies may differ from the W2‴ copies only where
// REV_S4 step 6b re-pinned it for release A4: inside the release-pin
// regions. In the tool that region runs over the constants from
// PLACEHOLDER to GUEST_AGENT_SHA, and only values and comments may change
// there. In the test it is the pins section.
func TestM5InstallInputsAreFrozen(t *testing.T) {
	read := func(dir, name string) string {
		t.Helper()
		b, err := os.ReadFile(dir + "/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for in, dir := range m5FrozenInputs {
		for name, want := range map[string]string{"m5_lab02_install.py": in.ToolSHA256, "test_m5_lab02_install.py": in.ToolTestSHA256,
			"checkpoint_transition_handoff.py": in.M5.HandoffToolSHA256, "checkpoint_transition_delivery.py": in.M5.DeliveryToolSHA256} {
			if got := digest([]byte(read(dir, name))); got != want {
				t.Fatalf("%s/%s: %s, installation %s binds %s", dir, name, got, in.Name, want)
			}
		}
		if (len(in.M5.Pending) != 0) != strings.Contains(read(dir, "README.md"), "M5Spec.Pending") {
			t.Fatalf("%s: the README must describe the pending values while any is pending", dir)
		}
		if !strings.Contains(read(dir, "README.md"), "`InstallM5"+strings.TrimPrefix(in.Name, "m5-")+"`") {
			t.Fatalf("%s: the README does not name its installation", dir)
		}
	}
	if len(m5FrozenHistory) != len(m5FrozenInputs) || m5FrozenHistory[len(m5FrozenHistory)-1] != CurrentM5 {
		t.Fatal("the frozen history must list every frozen copy and end with CurrentM5's")
	}
	// The bound installation's copies are the live files, byte for byte,
	// except where the REV_S5 re-pin (runbook step 6b) has re-pinned the live
	// G3 tool for release A5 before step 9 moves CurrentM5: inside the
	// release-pin regions (values and comments only in the tool; the test's
	// pins section), with no rewrite outside them. Step 9 makes this strict
	// again against the W2⁗ copies. A changed tool needs its own re-pin and a
	// new frozen copy, and r4 is bound to what ran.
	current, ok := m5FrozenInputs[CurrentM5]
	if !ok || current != "testdata/install-m5-20261130" {
		t.Fatalf("CurrentM5 %s has no frozen inputs of its own", CurrentM5.Name)
	}
	for name, repo := range m5FrozenFiles {
		b, err := os.ReadFile(repo)
		if err != nil {
			t.Fatal(err)
		}
		if p := frozenCopyDiffers(string(b), read(current, name), name, nil); p != "" {
			t.Fatalf("%s: the frozen copy in %s and %s %s (a changed tool needs its own re-pin, and r4 is bound to what ran)", name, current, repo, p)
		}
	}
	// Each earlier copy (history) differs from the next only inside the
	// release-pin regions and by the rewrites listed for it (#567's check
	// between the first two copies, REV_S3 step 6b's between the W2′ and W2″
	// ones, REV_S4 step 6b's between the W2″ and W2‴ ones).
	for i := 0; i+1 < len(m5FrozenHistory); i++ {
		from, to := m5FrozenHistory[i], m5FrozenHistory[i+1]
		old, next := m5FrozenInputs[from], m5FrozenInputs[to]
		for name := range m5FrozenFiles {
			if p := frozenCopyDiffers(read(next, name), read(old, name), name, m5FrozenRewrites[from][name]); p != "" {
				t.Fatalf("%s: the frozen copies in %s and %s %s", name, old, next, p)
			}
		}
	}
	// What r4 checks is read from the bound installation's frozen tool, in
	// full (it is the live tool). It also holds for the earlier copies
	// outside their release-pin regions (the loop above).
	tool := read(current, "m5_lab02_install.py")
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
		// The release block names what CurrentM5 binds.
		"'bin/node-agent': '" + CurrentM5.NodeAgentSHA256 + "'",
		"'bin/control-plane': '" + CurrentM5.ControlPlaneSHA256 + "'",
		"'bin/vmctl': '" + CurrentM5.VMCTLSHA256 + "'",
		"'share/systemd/agents-cloud-control-plane.service': '" + CurrentM5.CPUnitSHA256 + "'",
		"RELEASE_DIR_NAME = '" + filepath.Base(CurrentM5.Inputs[0]) + "'",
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

// frozenCopyDiffers returns "" when the older frozen copy hist differs from
// the newer copy cur only inside name's release-pin region (values and
// comments only in the tool) and by exactly the rewrites (each once in hist,
// its replacement once in cur), and otherwise what else differs.
func frozenCopyDiffers(cur, hist, name string, rewrites []struct{ frozen, live string }) string {
	if region := m5RepinRegions[name]; region.re != nil && cur != hist {
		c, cblock, cok := cutRegion(cur, region.re)
		h, hblock, hok := cutRegion(hist, region.re)
		if !cok || !hok {
			return "do not hold the release-pin region exactly once each"
		}
		if region.valuesOnly && repinShape(cblock) != repinShape(hblock) {
			return "differ in the release-pin region by more than pinned values and comments"
		}
		cur, hist = c, h
	}
	for _, r := range rewrites {
		if strings.Count(hist, r.frozen) != 1 || strings.Count(cur, r.live) != 1 {
			return "do not hold the REV_S3 rewrite exactly once each"
		}
		hist = strings.Replace(hist, r.frozen, r.live, 1)
	}
	if cur != hist {
		return "differ outside the release-pin region"
	}
	return ""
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

// m5REVS3Rewrites: the two changes to a G3 file outside its release-pin
// region that the REV_S3 re-pin (runbook step 6b) made. The first is
// condition 5 of the G12 REV_S3 delta (R6): #587 moved the helper's runtime
// workspace check into helperPreflightObserver, so the A3 test binds that
// property in either spelling, while the W2′ copy keeps the REV_S2 one. The
// second is post-freeze source drift: d1c44ba4 moved checkpoint_network.go's
// rebind-evidence refusal into qualificationRebindProof/sessionRebindProof,
// so the A3 test binds it in REV_S3's and the base's spelling (runbook step
// 6b, "Source drift after the freeze"). The test is not an r4 input beyond
// its frozen hash. Until step 9 they were allowed between the live test and
// the W2′ copy. Step 9 froze the new bytes (install-m5-20261127) and dropped
// that allowance: the live comparison is strict, and the two rewrites only
// record how the W2′ copy differs from the W2″ one (m5FrozenRewrites).
var m5REVS3Rewrites = map[string][]struct{ frozen, live string }{
	"test_m5_lab02_install.py": {{frozen: m5R6Frozen, live: m5R6Live}, {frozen: m5RebindFrozen, live: m5RebindLive}},
}

// m5RebindFrozen is the W2′ copy's line; m5RebindLive is what replaces it.
const m5RebindFrozen = `        self.assertIn('!evidence.NetworkRebind', go('internal/machines/checkpoint_network.go'))
`

const m5RebindLive = `        # REV_S3 spells it as a refusal (` + "`!evidence.NetworkRebind`" + `); d1c44ba4 (after the
        # freeze) moved it into qualificationRebindProof/sessionRebindProof. Either
        # spelling binds the same property: no rebind evidence, no admission.
        self.assertRegex(go('internal/machines/checkpoint_network.go'),
                         r'!evidence\.NetworkRebind \|\||== nil && evidence\.NetworkRebind && evidence\.Network\.Passed\(\)')
`

// m5R6Frozen is the W2′ copy's line; m5R6Live is what replaces it.
const m5R6Frozen = `        self.assertIn('installer.ValidateRuntimeWorkspace(snapshot, qualificationProfile.Workspace)', go('internal/localhelper/server.go'))
`

const m5R6Live = `        # The helper's generation policy (the one ObserveGenerationWithPolicy runs on every
        # validation) re-observes the installer config and refuses unless the runtime workspace
        # passes ValidateRuntimeWorkspace against qualificationProfile.Workspace, read at call
        # time, before the preflight digest. REV_S2 inlined that closure in server.go; REV_S3
        # (#587) builds it with helperPreflightObserver in policy.go. Either form binds it.
        server = go('internal/localhelper/server.go')
        self.assertEqual(server.count('ValidateRuntimeWorkspace('), 1)
        self.assertEqual(server.count('hostruntime.ObserveGenerationWithPolicy(resourceContext(ctx, c), qualificationProfile, policy)'), 1)
        inline = re.search(r'\n(\t+)policy := func\(ctx context\.Context\) \(string, error\) \{\n'
                           r'\1\tsnapshot, e := installer\.Observe\(ctx, config\)\n\1\tif e != nil \{\n\1\t\treturn "", e\n\1\t\}\n'
                           r'\1\tif e = installer\.ValidateRuntimeWorkspace\(snapshot, qualificationProfile\.Workspace\); e != nil \{\n'
                           r'\1\t\treturn "", e\n\1\t\}\n\1\treturn preflightPolicy\(config, snapshot\)\n\1\}\n', server)
        observer = re.search(r'\n(\t+)policy := helperPreflightObserver\(config, installer\.Observe, func\((\w+) installer\.Snapshot\) error \{\n'
                             r'\1\treturn installer\.ValidateRuntimeWorkspace\(\2, qualificationProfile\.Workspace\)\n\1\}\)\n', server)
        self.assertEqual([bool(inline), bool(observer)].count(True), 1)
        self.assertLess((inline or observer).end(), server.index('hostruntime.ObserveGenerationWithPolicy('))
        if observer:
            helper = go('internal/localhelper/policy.go')
            self.assertEqual(helper.count('func helperPreflightObserver('), 1)
            self.assertIn('func helperPreflightObserver(config installer.Config, observe func(context.Context, installer.Config) (installer.Snapshot, error), '
                          'workspace func(installer.Snapshot) error) hostruntime.PolicyObserver {\n'
                          '\treturn func(ctx context.Context, helperSHA256 string) (string, error) {\n'
                          '\t\tsnapshot, e := observe(ctx, config)\n\t\tif e != nil {\n\t\t\treturn "", e\n\t\t}\n'
                          '\t\tif e = workspace(snapshot); e != nil {\n\t\t\treturn "", e\n\t\t}\n'
                          '\t\treturn preflightPolicy(config, snapshot, helperSHA256)\n\t}\n}\n', helper)
`
