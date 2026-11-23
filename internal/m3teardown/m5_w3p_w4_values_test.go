package m3teardown

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// The W3′ and W4 evidence of the W2′ reinstall: the W3′ report (E–G, F.0
// stage, the G4 record, 22 November) and the W4 report (H, the handoff
// A2 → B2, 23 November). The first part of the W6 r4 pin PR copied these
// values from the raw evidence (the reports' r4 tables are verbatim copies of
// it, checked by script in that PR).
func w3pW4Reports(t *testing.T) (w3p, w4 string) {
	t.Helper()
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return read("../../docs/reports/m5-lab02-w3p-2026-11-22.md"), read("../../docs/reports/m5-lab02-w4-2026-11-22.md")
}

// The W3′/W4 identities r4 does not pin as fields (the database counts bind
// them as rows, and r4 reads the handoff backups against the installer's
// complete.json). They are listed so the reports stay consistent with the
// filled fields: the backups of the handoff are F.0's A2 unit, and the
// checkpoint W4 left is the proof's G4 checkpoint.
const (
	w3pMachine      = "83ca84e4c5b84e494f96a61a5bff2064"
	w3pResume       = "cc7e8370a61df573b77ad7d69c41e599"
	w3pRetirement   = "e1f688a6753f362cdbbea4cdb91ba3bb"
	w3pDisposal     = "d659864bd577f6b43907a0ec8b20d182"
	w3pNodeUnitA2   = "ccb16955bd9ffa07af97d2b6e8ef0a22d5dd39ff4ab45495b74b7c2671d6ce36"
	w4HelperUnitA2  = "043595a371cfee7f102d3e7936d523cc62303bdecfa2f77cda928e4ef08825b5"
	w4PreflightA2   = "249d8f642c716f76360e34bab9b287bb46d8d959664dee637bddf401380ea1fa"
	w4PolicyB       = "82ed6a503ecdc2b445a148a3a6b86f1c"
	w4ReceiptNoNewl = "a7047c32e4a5c47ad5ccacf2f0e6ef1e681167bd7ed7469f601853fb347cc3da" // the receipt bytes less the file's final newline
)

// m5W3pW4Problems lists every W3′ and W4 value of in that the two reports do
// not state exactly as bound. The rows are the reports' "What step 9's
// pending r4 fields need" tables and the F.0/F.2/H.1 send rows, rebuilt from
// the installation's own values, so a changed value no longer matches its
// row. It returns nil for the bound installation (TestM5W3pW4RecordedValues),
// and a mutant of any value is caught
// (TestM5W3pW4RecordedValuesCatchMutations).
func m5W3pW4Problems(in *Installation, w3p, w4 string) []string {
	var out []string
	s := in.M5
	row := func(name, text, report string) {
		if !strings.Contains(report, text) {
			out = append(out, fmt.Sprintf("%s: the report has no %q", name, text))
		}
	}
	short := func(h string) string {
		if len(h) < 8 {
			return "<short: " + h + ">"
		}
		return h[:8] + "…"
	}
	same := func(name, got, want string) {
		if got != want {
			out = append(out, fmt.Sprintf("%s = %q, want %q", name, got, want))
		}
	}
	day := strings.ReplaceAll(in.Day, "-", "") // DAY_D = DAY_T = 20261122

	// W3′ F.0: the re-sealed delivery stage (the stage directory's name is
	// the wrapper's hash prefix and DAY_D) and the wrapper it sealed.
	same("M5.DeliveryStage", s.DeliveryStage, LabRoot+"/m5-delivery-"+s.DeliveryToolSHA256[:8]+"-"+day)
	row("M5.DeliveryStage (dstage-dir)", fmt.Sprintf("| `dstage-dir` (`ccc2a81c…`) | `root:root 700 %s`, `delivery_stage_dir_created` |", s.DeliveryStage), w3p)
	row("M5.DeliveryStage (r4 table)", fmt.Sprintf("| `M5.DeliveryStage` | `%s` (`TOOL8=%s`, `DAY_D=%s`): wrapper `root 0400` `%s`, `inputs/`, `runs/`.", s.DeliveryStage, s.DeliveryToolSHA256[:8], day, short(s.DeliveryToolSHA256)), w3p)
	row("M5.DeliveryToolSHA256", fmt.Sprintf("| `checkpoint_transition_delivery.py` (`DT`) | `%s` |", s.DeliveryToolSHA256), w3p)
	row("M5.DeliveryStage (restored runs)", "`runs/` holds `retire` and `dispose`, both receipt `stage=restored`, `daemon_restored=true`, CLI exit 1, `node_receipt=absent`", w3p)
	row("NODE_UNIT_A2 (F.0)", fmt.Sprintf("**`node_unit_sha256=%s`** (`NODE_UNIT_A2`); `node_main_exe_sha256=%s` = `HELPER_A2`", w3pNodeUnitA2, short(s.HelperA)), w3p)

	// W3′ F.2/F.3: the proof's G4 record, cleared; nothing settled.
	row("M5.FaultCheckpoint/FaultOwner (r4 table)", fmt.Sprintf("| `FaultState` (G4 record) | one record directory `%s/%s/`: checkpoint `%s`, owner `%s`, project %d,", strings.TrimPrefix(s.FaultState, LabRoot+"/"), s.FaultCheckpoint, short(s.FaultCheckpoint), s.FaultOwner, G4Project), w3p)
	row("M5.FaultState (record path)", fmt.Sprintf("`%s/%s/`", s.FaultState, s.FaultCheckpoint), w3p)
	row("M5.FaultCheckpoint (E.4)", fmt.Sprintf("checkpoint **`%s`**, suspend op", s.FaultCheckpoint), w3p)
	row("M5.FaultOwner (E.1)", fmt.Sprintf("create/owner op **`%s`**", s.FaultOwner), w3p)
	row("M5.FaultCheckpoint/FaultOwner (selection)", fmt.Sprintf("`checkpoint_store checkpoint=%s owner=%s layout=fleet source=discovered`", short(s.FaultCheckpoint), short(s.FaultOwner)), w3p)
	row("record cleared", "`fault-cleared` printed `fault_quota_state=clear` and `record=cleared`.", w3p)
	if len(s.FaultSettled) != 0 {
		out = append(out, fmt.Sprintf("W3′ settled no missed fault, so FaultSettled is empty: %+v", s.FaultSettled))
	}
	row("M5.FaultSettled", "`FaultSettled` stays empty: no missed fault", w3p)
	row("W3′ machine/attempt/retirement/disposal", fmt.Sprintf("Checkpoint `%s` is\n`resume_retryable` on helper A2. It has exactly one claimed, never-launched,\nretired and disposed resume attempt (`%s`). The\nmachine `%s` is `suspended`/`suspended`.", s.FaultCheckpoint, w3pResume, w3pMachine), w3p)
	row("W3′ retirement/disposal (r4 table)", fmt.Sprintf("| Checkpoints / resume attempts so far (this DB) | 1 checkpoint (`%s`), 1 resume attempt (`%s`), 1 retirement (`%s`, 1 execution), 1 disposal (`%s`, 1 execution), 0 incomplete disposals.", short(s.FaultCheckpoint), short(w3pResume), short(w3pRetirement), short(w3pDisposal)), w3p)
	row("W3′ retirement", fmt.Sprintf("**RETIRE_OP `%s`**", w3pRetirement), w3p)
	row("W3′ disposal", fmt.Sprintf("**DISPOSE_OP `%s`**", w3pDisposal), w3p)
	// W4 starts from that checkpoint, unchanged.
	row("W4 checkpoint", fmt.Sprintf("checkpoint `%s` is `resume_retryable`, now on\n  helper B2;", s.FaultCheckpoint), w4)
	row("W4 machine", fmt.Sprintf("machine `%s` is `suspended`/`suspended`;", w3pMachine), w4)

	// W4 H.1: the stage (the tool's hash prefix and DAY_T) and the seal.
	same("M5.HandoffStage", s.HandoffStage, LabRoot+"/m5-handoff-"+s.HandoffToolSHA256[:8]+"-"+day)
	row("M5.HandoffStage (r4 table)", fmt.Sprintf("| `M5.HandoffStage` | `%s` | `hstage-dir` output (`DAY` = `DAY_T` = `%s`) |", s.HandoffStage, day), w4)
	row("M5.HandoffStage (hstage-dir)", fmt.Sprintf("| `hstage-dir` (`f6e9eb2f…`) | `root:root 700 %s`, `handoff_stage_dir_created` |", s.HandoffStage), w4)
	row("M5.HandoffToolSHA256", fmt.Sprintf("| `checkpoint_transition_handoff.py` (`HT`) | `%s` |", s.HandoffToolSHA256), w4)
	row("M5.HandoffConfigSHA256 (r4 table)", fmt.Sprintf("| `M5.HandoffConfigSHA256` | `%s` | `hstage-seal` `handoff_config_sha256` |", s.HandoffConfigSHA256), w4)
	row("M5.HandoffConfigSHA256 (seal)", fmt.Sprintf("| `handoff_config_sha256` (**`CONFIG_SHA`**) | `…/%s/handoff.json` | `%s` |", strings.TrimPrefix(s.HandoffStage, LabRoot+"/"), s.HandoffConfigSHA256), w4)
	row("M5.TargetNodeUnitSHA256 (r4 table)", fmt.Sprintf("| `M5.TargetNodeUnitSHA256` (`NODE_UNIT_B`) | `%s` | `hstage-seal`, and `node_unit_sha256` after H.2 |", s.TargetNodeUnitSHA256), w4)
	row("M5.TargetNodeUnitSHA256 (seal)", fmt.Sprintf("| `target_node_unit_sha256` (**`NODE_UNIT_B`**) | `…/target/%s` | `%s` |", NodeUnit, s.TargetNodeUnitSHA256), w4)
	row("M5.TargetHelperUnitSHA256 (r4 table)", fmt.Sprintf("| `M5.TargetHelperUnitSHA256` | `%s` | `hstage-seal`, and `helper_unit_sha256` after H.2 |", s.TargetHelperUnitSHA256), w4)
	row("M5.TargetHelperUnitSHA256 (seal)", fmt.Sprintf("| `target_helper_unit_sha256` | `…/target/%s` | `%s` |", HelperUnit, s.TargetHelperUnitSHA256), w4)
	row("M5.TargetPreflightSHA256 (r4 table)", fmt.Sprintf("| `M5.TargetPreflightSHA256` | `%s` | `hstage-seal` `target_preflight`, and receipt `changes` |", s.TargetPreflightSHA256), w4)
	row("M5.TargetPreflightSHA256 (seal)", fmt.Sprintf("| `target_preflight` | `…/target/preflight.json` | `%s` |", s.TargetPreflightSHA256), w4)
	// The handoff's sources are the installer's A2 bytes (F.0's node unit),
	// and its binaries are HelperA → HelperB.
	row("units node (A2)", fmt.Sprintf("| `units` node (= `NODE_UNIT_A2`, F.0) | `%s/%s` | `%s` |", UnitDir, NodeUnit, w3pNodeUnitA2), w4)
	row("units helper (A2)", fmt.Sprintf("| `units` helper | `%s/%s` | `%s` |", UnitDir, HelperUnit, w4HelperUnitA2), w4)
	row("preflight (A2)", fmt.Sprintf("| `preflight.json` (source) | ″ | `%s` |", w4PreflightA2), w4)
	row("installed_binary", fmt.Sprintf("| `installed_binary` (= `HELPER_A2`) | `%s/releases/%s…/node-agent` | `%s` |", ReleaseRoot, s.HelperA[:8], s.HelperA), w4)
	row("target_binary", fmt.Sprintf("| `target_binary` (= `HELPER_B2`) | `%s/extracted/bin/node-agent` | `%s` |", in.Inputs[1], s.HelperB), w4)

	// W4 H.2: the run name and the completed receipt (its bytes as the
	// payload printed them: the file's own final newline included).
	row("M5.HandoffWork (r4 table)", fmt.Sprintf("| `M5.HandoffWork` | `%s` | `handoff-run.sh WORK=%s` |", s.HandoffWork, s.HandoffWork), w4)
	row("M5.HandoffWork (H.2)", fmt.Sprintf("`WORK=%s`,\n`MODE=run`, `GATE=h6d`, `CONFIG_SHA` `%s`", s.HandoffWork, short(s.HandoffConfigSHA256)), w4)
	row("M5.HandoffReceiptSHA256 (r4 table)", fmt.Sprintf("| `M5.HandoffReceiptSHA256` | `%s` | the SHA-256 of `runs/%s/handoff.json` (6,099 B, `receipt_stage=completed`).", s.HandoffReceiptSHA256, s.HandoffWork), w4)
	row("M5.HandoffReceiptSHA256 (receipt path)", fmt.Sprintf("The receipt is `runs/%s/handoff.json`, 6,099 B:", s.HandoffWork), w4)
	if s.HandoffReceiptSHA256 == w4ReceiptNoNewl {
		out = append(out, "M5.HandoffReceiptSHA256 is the receipt hashed without the file's final newline")
	}
	row("receipt changes", fmt.Sprintf("| `changes` | the node unit → `%s`, the helper unit → `%s`, `preflight.json` → `%s` |", short(s.TargetNodeUnitSHA256), short(s.TargetHelperUnitSHA256), short(s.TargetPreflightSHA256)), w4)
	row("receipt backups", fmt.Sprintf("| `backups` | `runs/%s/source-0` node unit `%s` (mode 0644), `source-1` helper unit `%s` (0644), `source-2` preflight `%s` (0600) |", s.HandoffWork, short(w3pNodeUnitA2), short(w4HelperUnitA2), short(w4PreflightA2)), w4)
	row("receipt target_release", fmt.Sprintf("| `target_release` | `%s/releases/%s/node-agent` |", ReleaseRoot, s.HelperB), w4)
	row("checklist binaries", fmt.Sprintf("the receipt's `installed_binary` is `HELPER_A2` `%s` and its\n  `target_binary` is `HELPER_B2` `%s`;", short(s.HelperA), short(s.HelperB)), w4)
	row("checklist tool", fmt.Sprintf("`HandoffToolSHA256` is still `%s` (the sealed tool's\n  `sha256sum -c` printed `OK`).", short(s.HandoffToolSHA256)), w4)
	// H.4: POLICY_B (not an r4 field; I.1 takes it in W5).
	row("POLICY_B", fmt.Sprintf("**`POLICY_B` = `%s`** (≠ A's);", w4PolicyB), w4)
	return out
}

// TestM5W3pW4RecordedValues binds every W3′ and W4 value of the W2′
// reinstall to the window reports they were copied from.
func TestM5W3pW4RecordedValues(t *testing.T) {
	w3p, w4 := w3pW4Reports(t)
	for _, p := range m5W3pW4Problems(InstallM520261122, w3p, w4) {
		t.Error(p)
	}
	// Each value is filled, never pending again.
	for _, p := range InstallM520261122.M5.Pending {
		if p.Field != "M5.Transition" {
			t.Errorf("%s is pending again", p.Field)
		}
	}
}

// TestM5W3pW4RecordedValuesCatchMutations: changing any one W3′ or W4
// value (to the likeliest copy errors: the first install's, W3c's or W3b's
// value, a neighbour's hash, the receipt without its final newline) is
// caught.
func TestM5W3pW4RecordedValuesCatchMutations(t *testing.T) {
	w3p, w4 := w3pW4Reports(t)
	first := InstallM520261120.M5
	for name, mutate := range map[string]func(s *M5Spec){
		"DeliveryStage W3b":         func(s *M5Spec) { s.DeliveryStage = first.DeliveryStage },
		"DeliveryStage day":         func(s *M5Spec) { s.DeliveryStage = LabRoot + "/m5-delivery-ec0c3532-20261123" },
		"DeliveryToolSHA256":        func(s *M5Spec) { s.DeliveryToolSHA256 = strings.Repeat("e", 64) },
		"FaultCheckpoint W3c":       func(s *M5Spec) { s.FaultCheckpoint = "077b6672858411256e5e3d12f378115d" },
		"FaultCheckpoint resume":    func(s *M5Spec) { s.FaultCheckpoint = w3pResume },
		"FaultOwner W3c":            func(s *M5Spec) { s.FaultOwner = "a65ea46dedfccf296f11b17457b31699" },
		"FaultOwner machine":        func(s *M5Spec) { s.FaultOwner = w3pMachine },
		"Fault swapped":             func(s *M5Spec) { s.FaultCheckpoint, s.FaultOwner = s.FaultOwner, s.FaultCheckpoint },
		"FaultState":                func(s *M5Spec) { s.FaultState = LabRoot + "/m5-g4-fault-2" },
		"FaultSettled":              func(s *M5Spec) { s.FaultSettled = []FaultRecord{{s.FaultCheckpoint, s.FaultOwner}} },
		"HandoffStage W2 day":       func(s *M5Spec) { s.HandoffStage = LabRoot + "/m5-handoff-407fc408-20261123" },
		"HandoffStage stand-in":     func(s *M5Spec) { s.HandoffStage = first.HandoffStage },
		"HandoffWork":               func(s *M5Spec) { s.HandoffWork = "h2" },
		"HandoffToolSHA256":         func(s *M5Spec) { s.HandoffToolSHA256 = strings.Repeat("4", 64) },
		"HandoffConfigSHA256":       func(s *M5Spec) { s.HandoffConfigSHA256 = s.HandoffReceiptSHA256 },
		"HandoffReceiptSHA256":      func(s *M5Spec) { s.HandoffReceiptSHA256 = s.HandoffConfigSHA256 },
		"HandoffReceipt no newline": func(s *M5Spec) { s.HandoffReceiptSHA256 = w4ReceiptNoNewl },
		"TargetNodeUnit A2":         func(s *M5Spec) { s.TargetNodeUnitSHA256 = w3pNodeUnitA2 },
		"Target units swapped": func(s *M5Spec) {
			s.TargetNodeUnitSHA256, s.TargetHelperUnitSHA256 = s.TargetHelperUnitSHA256, s.TargetNodeUnitSHA256
		},
		"TargetHelperUnit A2": func(s *M5Spec) { s.TargetHelperUnitSHA256 = w4HelperUnitA2 },
		"TargetPreflight A2":  func(s *M5Spec) { s.TargetPreflightSHA256 = w4PreflightA2 },
		"TargetPreflight":     func(s *M5Spec) { s.TargetPreflightSHA256 = s.TargetPreflightSHA256[:63] + "3" },
		"HelperA":             func(s *M5Spec) { s.HelperA = first.HelperA },
		"HelperB":             func(s *M5Spec) { s.HelperB = first.HelperB },
	} {
		t.Run(name, func(t *testing.T) {
			in := copyInstallation(InstallM520261122)
			mutate(in.M5)
			if len(m5W3pW4Problems(in, w3p, w4)) == 0 {
				t.Fatalf("mutant %s passed", name)
			}
		})
	}
	if p := m5W3pW4Problems(InstallM520261122, w3p, w4); len(p) != 0 {
		t.Fatalf("a mutant changed the bound installation: %v", p)
	}
}
