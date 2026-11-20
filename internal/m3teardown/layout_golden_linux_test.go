//go:build linux

package m3teardown

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

var updateM3LayoutGolden = flag.Bool("update-m3-layout-golden", false, "rewrite testdata/m3-layout-golden.json (only from the pre-Layout base)")

// m3LayoutRender is everything Use binds for one M3 installation, plus the
// allowlist and expected journal it prints and checks.
func m3LayoutRender(t *testing.T, in *Installation) map[string]any {
	t.Helper()
	Use(in)
	var allow bytes.Buffer
	PrintAllowlist(&allow)
	return map[string]any{
		"archive_id": ArchiveID, "boot_id": BootID, "reserved_node_id": ReservedNodeID, "database_name": DatabaseName, "database_role": DatabaseRole,
		"stage": Stage, "state_dir": StateDir, "decision_file": DecisionFile, "tool_dir": ToolDir, "journal_prefix": JournalPrefix,
		"service_plan_prefix": ServicePlanPrefix, "authorized_key_prefix": AuthorizedKeyPrefix, "receipt_prefixes": ReceiptPrefixes,
		"install_state": InstallState, "install_journal": InstallJournal, "ca_dir": CADir, "forward_home": ForwardHome, "sshd_fragment": SSHDFragment,
		"forward_user": ForwardUser, "forward_uid": ForwardUID, "forward_gid": ForwardGID, "runtime_root": RuntimeRoot, "node_state": NodeState,
		"service_journal": ServiceJournal, "network_journal": NetworkJournal, "fragment_text": FragmentText, "owned_cgroups": ownedCgroups,
		"db_ident": dbIdent.String(), "scope": scope, "anchors": Anchors, "left_in_place": LeftInPlace,
		"allowlist": allow.String(), "expected_journal": ExpectedJournal(),
	}
}

// TestM3LayoutMatchesPreLayoutBase: r2 and r3 bind exactly what they bound
// before the per-tool Layout refactor (golden generated on the PR base e852a209,
// which has no Layout, with -update-m3-layout-golden).
func TestM3LayoutMatchesPreLayoutBase(t *testing.T) {
	defer Use(Current)
	got := map[string]any{}
	for name, in := range map[string]*Installation{"r2-20261118": Install20261118, "r3-20261119": Install20261119} {
		got[name] = m3LayoutRender(t, in)
	}
	raw, err := json.MarshalIndent(got, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = append(raw, '\n')
	path := filepath.Join("testdata", "m3-layout-golden.json")
	if *updateM3LayoutGolden {
		if err = os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(raw, want) {
		t.Fatalf("r2/r3 bindings differ from the pre-Layout base:\n%s", raw)
	}
}
