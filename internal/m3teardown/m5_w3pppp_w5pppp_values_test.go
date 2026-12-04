package m3teardown

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The W3⁗, W4⁗ and W5⁗ evidence of the W2⁗ reinstall: the W3⁗ report (E–G,
// the F.0 stage and the G4 record, #919), the W4⁗ report (H, the handoff
// A5 → B5, #922) and the W5⁗ report (I–K, the retry, #925). The W6 r4 pin
// PR (REV_S5 step 13) copied these values from the raw evidence
// (m5-lab02-w3pppp-20261204, m5-lab02-w4pppp-20261204 and
// m5-lab02-w5pppp-retry-20261204, outside private/): the reports' r4 tables
// are verbatim copies of it, checked by script in that PR.
func w3ppppW5ppppReports(t *testing.T) (w3, w4, w5 string) {
	t.Helper()
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return read("../../docs/reports/m5-lab02-w3pppp-2026-12-04.md"), read("../../docs/reports/m5-lab02-w4pppp-2026-12-04.md"),
		read("../../docs/reports/m5-lab02-w5pppp-2026-12-04.md")
}

// The W3⁗–W5⁗ identities r4 does not pin as fields (the database counts bind
// them as rows, and r4 reads the handoff's sources against the installer's
// complete.json). They are listed so the reports stay consistent with the
// filled fields: the handoff's sources are F.0's A5 unit, and the rows W5⁗
// left are the proof's checkpoint and its successor.
const (
	w3ppppMachine      = "3d445914f3ffb7e87fa18a2ee09e87bd"
	w3ppppSuspend      = "54530fc67046b8928fa29d5bb184442d"
	w3ppppResume       = "5112fca09923f4d32c742cb02432fa03"
	w3ppppRetirement   = "5443589efd82b6d349071f53e6769344"
	w3ppppDisposal     = "8994c5f9082a5ab993cfef15c69637d5"
	w3ppppNodeUnitA5   = "ec06162c03ffaf96eaf2d3c9b9bc47fb099118c734dcab1b949fc993ba185f2d"
	w4ppppHelperUnitA5 = "abb8ec173896bc9ed7af3a1a8b16c016ea393d66b5389a4453a443729fac5ae2"
	w4ppppPreflightA5  = "aae9fab89474e922bc933875913918e1016584830d462a1b4e97a3636a55e1f1"
	w4ppppJournal      = "88a3377b61f44ed2b5d209943af864e18b5e0addcc3c1177e181f4379fda325e"
	// the receipt bytes less the file's final newline
	w4ppppReceiptNoNewl = "574a6df84efbb1c73f99eae48ab5197e7595fb66c68f88b5420bce6580caa29a"
	w5ppppSuccessor     = "56b71e55fa8e8e006d519d4eb1040516"
	w5ppppTransitionOp  = "b01ab9ee6e55fc337853e29618beb086"
	w5ppppK1Resume      = "eaf6b211059ce330f757a9ee5cf44b02"
	w5ppppPreparation   = "3fe1546cc11b2d0b0ff2f4db1a4609d5"
)

// m5W3ppppW5ppppProblems lists every W3⁗, W4⁗ and W5⁗ value of in that the
// three reports do not state exactly as bound. The rows are the W4⁗ and W5⁗
// reports' "values for the W6 r4 pin PR" tables, the W5⁗ count table, and
// the F.0/F.2/H.1/H.2 rows, rebuilt from the installation's own values, so a
// changed value no longer matches its row. It returns nil for the bound
// installation (TestM5W3ppppW5ppppRecordedValues), and a mutant of any value
// is caught (TestM5W3ppppW5ppppRecordedValuesCatchMutations).
func m5W3ppppW5ppppProblems(in *Installation, w3, w4, w5 string) []string {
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
	ends := func(h string) string { // the W5⁗ table's first8…last4 form
		if len(h) < 12 {
			return "<short: " + h + ">"
		}
		return h[:8] + "…" + h[len(h)-4:]
	}
	same := func(name, got, want string) {
		if got != want {
			out = append(out, fmt.Sprintf("%s = %q, want %q", name, got, want))
		}
	}
	day := strings.ReplaceAll(in.Day, "-", "") // DAY_D⁗ = DAY_T = 20261204

	// Nothing is pending and no stand-in is left.
	if len(s.Pending) != 0 || len(standInFields(in)) != 0 {
		out = append(out, fmt.Sprintf("pending %v, stand-ins %v", pendingFieldList(s), standInFields(in)))
	}

	// W3⁗ F.0: the re-sealed delivery stage (the stage directory's name is
	// the wrapper's hash prefix and DAY_D⁗) and the A5 node unit it sealed.
	same("M5.DeliveryStage", s.DeliveryStage, LabRoot+"/m5-delivery-"+s.DeliveryToolSHA256[:8]+"-"+day)
	row("M5.DeliveryStage (dstage-dir)", fmt.Sprintf("| `dstage-dir` (`2e68b124…`, 12:30:47Z) | `root:root 700 %s`, `delivery_stage_dir_created` |", s.DeliveryStage), w3)
	row("M5.DeliveryStage (DAY_D⁗)", fmt.Sprintf("the delivery stage is `%s`, so\n  `DAY_D⁗ = %s`.", s.DeliveryStage, day), w3)
	row("M5.DeliveryStage (W5⁗ table)", fmt.Sprintf("| `M5.DeliveryStage` (item 1) | `%s` | W3⁗ `dstage-dir` (`root:root 700 …`, `delivery_stage_dir_created`) |", s.DeliveryStage), w5)
	row("NODE_UNIT_A5 (F.0)", fmt.Sprintf("**`node_unit_sha256=%s`** (`NODE_UNIT_A5`). `node_main_exe_sha256=%s` = `HELPER_A5`", w3ppppNodeUnitA5, short(s.HelperA)), w3)

	// W3⁗ F.2/F.3: the proof's G4 record, cleared; nothing settled.
	row("M5.FaultCheckpoint/FaultOwner (W5⁗ table)", fmt.Sprintf("| `M5.FaultCheckpoint`, `M5.FaultOwner` (item 1) | `%s`, `%s` | W3⁗ `fault-set/output.txt` line 3 (`mode=apply checkpoint=… owner=… project=%d`); `fault-cleared` `record=cleared` |", s.FaultCheckpoint, s.FaultOwner, G4Project), w5)
	row("M5.FaultCheckpoint (E.4 S0)", fmt.Sprintf("Checkpoint **`%s`**, created (CP admission;", s.FaultCheckpoint), w3)
	row("M5.FaultCheckpoint (state left)", fmt.Sprintf("- checkpoint `%s` is `resume_retryable` on helper A5;", s.FaultCheckpoint), w3)
	row("M5.FaultCheckpoint (F.3 event)", fmt.Sprintf("checkpoint=%s operation=%s", s.FaultCheckpoint, w3ppppResume), w3)
	row("M5.FaultOwner (E.1)", fmt.Sprintf("create/owner op **`%s`** (`SOURCE_OP`)", s.FaultOwner), w3)
	row("M5.FaultOwner (SOURCE_OP)", fmt.Sprintf("- **`SOURCE_OP`** (source owner): `%s`;", s.FaultOwner), w3)
	row("M5.FaultCheckpoint/FaultOwner (selection)", fmt.Sprintf("`checkpoint_store checkpoint=%s owner=%s layout=fleet source=discovered`", short(s.FaultCheckpoint), short(s.FaultOwner)), w3)
	row("M5.FaultCheckpoint/FaultOwner (values)", fmt.Sprintf("- `CHECKPOINT` `%s`, `MACHINE` `%s`, `OWNER` = `SOURCE_OP`,\n  `SUSPEND_OP` `%s`.", s.FaultCheckpoint, w3ppppMachine, w3ppppSuspend), w3)
	same("M5.FaultState", s.FaultState, LabRoot+"/m5-g4-fault")
	row("fault-set project", fmt.Sprintf("`would_set … project=%d bhard_mib=1824`, `fault_quota_set_verified`", G4Project), w3)
	row("record cleared", "`fault-cleared` (`MODE=verify`) printed `fault_quota_state=clear` and `record=cleared`.", w3)
	if len(s.FaultSettled) != 0 {
		out = append(out, fmt.Sprintf("W3⁗ settled no missed fault, so FaultSettled is empty: %+v", s.FaultSettled))
	}
	row("M5.FaultSettled (W5⁗ table)", "| `M5.FaultSettled` | empty (F.3 did not miss the fault) | W3⁗ report |", w5)
	row("M5.FaultSettled (F.3)", "- **F.3 passed at the first attempt.**", w3)
	row("W3⁗ resume", fmt.Sprintf("- **`RESUME_OP`:** `%s`;", w3ppppResume), w3)
	row("W3⁗ retirement", fmt.Sprintf("**`RETIRE_OP` `%s`**", w3ppppRetirement), w3)
	row("W3⁗ disposal", fmt.Sprintf("**`DISPOSE_OP` `%s`**", w3ppppDisposal), w3)

	// W4⁗ H.1: the stage (the tool's hash prefix and DAY_T) and the seal.
	same("M5.HandoffStage", s.HandoffStage, LabRoot+"/m5-handoff-"+s.HandoffToolSHA256[:8]+"-"+day)
	row("M5.HandoffStage (r4 table)", fmt.Sprintf("| `M5.HandoffStage` | `%s` | `hstage-dir` output (`DAY` `%s`, equal to release B5's `DAY_T`) |", s.HandoffStage, day), w4)
	row("M5.HandoffStage (hstage-dir)", fmt.Sprintf("| `hstage-dir` (`e4201fa0…`) | `root:root 700 %s`, `handoff_stage_dir_created` |", s.HandoffStage), w4)
	row("M5.HandoffStage/Work (W5⁗ table)", fmt.Sprintf("| `M5.HandoffStage`, `HandoffWork` (item 2) | `%s`, `%s` | W4⁗ report |", s.HandoffStage, s.HandoffWork), w5)
	row("M5.HandoffToolSHA256", fmt.Sprintf("- `HandoffToolSHA256` is still `%s` (the sealed tool's `sha256sum -c` printed `OK`).", short(s.HandoffToolSHA256)), w4)
	row("M5.HandoffConfigSHA256 (r4 table)", fmt.Sprintf("| `M5.HandoffConfigSHA256` | `%s` | `hstage-seal` `handoff_config_sha256` (recomputed from the printed bytes) |", s.HandoffConfigSHA256), w4)
	row("M5.HandoffConfigSHA256 (seal)", fmt.Sprintf("| `handoff_config_sha256` (**`CONFIG_SHA`**) | `…/%s/handoff.json` | `%s` |", strings.TrimPrefix(s.HandoffStage, LabRoot+"/"), s.HandoffConfigSHA256), w4)
	row("M5.HandoffConfigSHA256 (W5⁗ table)", fmt.Sprintf("| `M5.HandoffConfigSHA256` | `%s` | W4⁗ `hstage-seal` |", s.HandoffConfigSHA256), w5)
	row("M5.TargetNodeUnitSHA256 (r4 table)", fmt.Sprintf("| `M5.TargetNodeUnitSHA256` (`NODE_UNIT_B5`) | `%s` | `hstage-seal`, and `node_unit_sha256` after H.2 |", s.TargetNodeUnitSHA256), w4)
	row("M5.TargetNodeUnitSHA256 (seal)", fmt.Sprintf("| `target_node_unit_sha256` (**`NODE_UNIT_B5`**) | `…/target/%s` | `%s` |", NodeUnit, s.TargetNodeUnitSHA256), w4)
	row("M5.TargetHelperUnitSHA256 (r4 table)", fmt.Sprintf("| `M5.TargetHelperUnitSHA256` | `%s` | `hstage-seal`, and `helper_unit_sha256` after H.2 |", s.TargetHelperUnitSHA256), w4)
	row("M5.TargetHelperUnitSHA256 (seal)", fmt.Sprintf("| `target_helper_unit_sha256` | `…/target/%s` | `%s` |", HelperUnit, s.TargetHelperUnitSHA256), w4)
	row("M5.TargetPreflightSHA256 (r4 table)", fmt.Sprintf("| `M5.TargetPreflightSHA256` | `%s` | `hstage-seal` `target_preflight`, and receipt `changes` |", s.TargetPreflightSHA256), w4)
	row("M5.TargetPreflightSHA256 (seal)", fmt.Sprintf("| `target_preflight` | `…/target/preflight.json` | `%s` |", s.TargetPreflightSHA256), w4)
	row("M5.Target* (W5⁗ table)", fmt.Sprintf("| `M5.TargetNodeUnitSHA256`, `TargetHelperUnitSHA256`, `TargetPreflightSHA256` | `%s`, `%s`, `%s` | W4⁗ `hstage-seal` |",
		ends(s.TargetNodeUnitSHA256), ends(s.TargetHelperUnitSHA256), ends(s.TargetPreflightSHA256)), w5)
	// The handoff's sources are the installer's A5 bytes (F.0's node unit),
	// and its binaries are HelperA → HelperB.
	row("units node (A5)", fmt.Sprintf("| `units` node (= **`NODE_UNIT_A5`**, W3⁗ F.0) | `%s/%s` | `%s` |", UnitDir, NodeUnit, w3ppppNodeUnitA5), w4)
	row("units helper (A5)", fmt.Sprintf("| `units` helper | `%s/%s` | `%s` |", UnitDir, HelperUnit, w4ppppHelperUnitA5), w4)
	row("preflight (A5)", fmt.Sprintf("| `preflight.json` (source) | ″ | `%s` |", w4ppppPreflightA5), w4)
	row("installed_binary", fmt.Sprintf("| `installed_binary` (= `HELPER_A5`) | `%s/releases/%s/node-agent` | `%s` |", ReleaseRoot, short(s.HelperA), s.HelperA), w4)
	row("target_binary", fmt.Sprintf("| `target_binary` (= `HELPER_B5`) | `%s/extracted/bin/node-agent` | `%s` |", in.Inputs[1], s.HelperB), w4)
	row("installer_journal", fmt.Sprintf("| `installer_journal` | `%s/complete.json` | `%s` |", in.Layout.ServiceJournal, w4ppppJournal), w4)

	// W4⁗ H.2: the run name and the completed receipt (its bytes as the
	// payload printed them: the file's own final newline included).
	row("M5.HandoffWork (r4 table)", fmt.Sprintf("| `M5.HandoffWork` | `%s` | `handoff-run.sh WORK=%s` |", s.HandoffWork, s.HandoffWork), w4)
	row("M5.HandoffWork (H.2)", fmt.Sprintf("`WORK=%s`, `MODE=run`, `GATE=h6d`, `CONFIG_SHA`\n`%s`) ran once:", s.HandoffWork, short(s.HandoffConfigSHA256)), w4)
	row("M5.HandoffReceiptSHA256 (r4 table)", fmt.Sprintf("| `M5.HandoffReceiptSHA256` | `%s` | the SHA-256 of `runs/%s/handoff.json` (6,090 B, `receipt_stage=completed`)", s.HandoffReceiptSHA256, s.HandoffWork), w4)
	row("M5.HandoffReceiptSHA256 (receipt path)", fmt.Sprintf("The receipt is `runs/%s/handoff.json`, 6,090 B:", s.HandoffWork), w4)
	row("M5.HandoffReceiptSHA256 (W5⁗ table)", fmt.Sprintf("| `M5.HandoffReceiptSHA256` | `%s` | W4⁗ (receipt names `HELPER_A5`/`HELPER_B5` under `config`) |", s.HandoffReceiptSHA256), w5)
	if s.HandoffReceiptSHA256 == w4ppppReceiptNoNewl {
		out = append(out, "M5.HandoffReceiptSHA256 is the receipt hashed without the file's final newline")
	}
	row("receipt changes", fmt.Sprintf("| `changes` | the node unit → `%s`, the helper unit → `%s`, `preflight.json` → `%s` |", short(s.TargetNodeUnitSHA256), short(s.TargetHelperUnitSHA256), short(s.TargetPreflightSHA256)), w4)
	row("receipt backups", fmt.Sprintf("| `backups` | `runs/%s/source-0` node unit `%s` (mode 0644), `source-1` helper unit `%s` (0644), `source-2` preflight `%s` (0600) |", s.HandoffWork, short(w3ppppNodeUnitA5), short(w4ppppHelperUnitA5), short(w4ppppPreflightA5)), w4)
	row("receipt target_release", fmt.Sprintf("| `target_release` | `%s/releases/%s/node-agent` |", ReleaseRoot, s.HelperB), w4)
	row("checklist binaries", fmt.Sprintf("- the receipt's `config.installed_binary` is `HELPER_A5` `%s` and its `config.target_binary` is\n  `HELPER_B5` `%s`", short(s.HelperA), short(s.HelperB)), w4)

	// W5⁗ (I–K, the retry): the observed counts at the close equal the
	// runbook's success path over this fresh database, so they are kept
	// (checklist item 3), and every open, unexpired or canceled count is 0.
	tr := s.Transition
	if tr != m5RerunSuccessTransition {
		out = append(out, fmt.Sprintf("M5.Transition %+v is not the W5⁗ report's m5RerunSuccessTransition", tr))
	}
	if tr.CheckpointsNotRetired != 0 || tr.ResumeRetirementsOpen != 0 || tr.ResumeDisposalsOpen != 0 || tr.OrdinaryResumeDisposals != 0 ||
		tr.TransitionAttemptsOpen != 0 || tr.LifecycleOpen != 0 || tr.OwnerObservationsOpen != 0 || tr.GrantsUnexpired != 0 ||
		tr.PreparationsUnexpired != 0 || tr.TransitionCancellations != 0 || tr.IncarnationsCanceled != 0 {
		out = append(out, fmt.Sprintf("W5⁗ left every row complete, expired and uncanceled: %+v", tr))
	}
	row("M5.Transition (W5⁗ table)", "| **`M5.Transition` (item 3)** | **equal to `m5RerunSuccessTransition`** (below) | `holds-close` (= `holds-k3`) |", w5)
	both := "both `retired`"
	if tr.CheckpointsNotRetired != 0 {
		both = fmt.Sprintf("%d not `retired`", tr.CheckpointsNotRetired)
	}
	row("M5.Transition checkpoints", fmt.Sprintf("| `checkpoints` | %d (`%s` and `%s`, %s) | %d |", tr.Checkpoints, short(s.FaultCheckpoint), short(w5ppppSuccessor), both, tr.Checkpoints), w5)
	row("M5.Transition resume_attempts", fmt.Sprintf("| `resume_attempts` | %d (F.3 `%s`, I.4 `%s`, K.1 `%s`) | %d |", tr.ResumeAttempts, short(w3ppppResume), short(w5ppppTransitionOp), short(w5ppppK1Resume), tr.ResumeAttempts), w5)
	row("M5.Transition retirements/disposals", fmt.Sprintf("| `resume_retirements` / `resume_disposals` | %d / %d (`%s`, `%s`, complete) | %d / %d |", tr.ResumeRetirements, tr.ResumeDisposals, short(w3ppppRetirement), short(w3ppppDisposal), tr.ResumeRetirements, tr.ResumeDisposals), w5)
	row("M5.Transition transition_attempts", fmt.Sprintf("| `transition_attempts` | %d, completed 19:15:25.171312Z | %d |", tr.TransitionAttempts, tr.TransitionAttempts), w5)
	row("M5.Transition preparations", fmt.Sprintf("| `preparations` | %d (`%s`) | %d |", tr.Preparations, short(w5ppppPreparation), tr.Preparations), w5)
	row("M5.Transition lifecycle", fmt.Sprintf("| `lifecycle_collection` / `_cleanup` / `_other` | %d / %d / %d | %d / %d / %d |", tr.LifecycleCollection, tr.LifecycleCleanup, tr.LifecycleOther, tr.LifecycleCollection, tr.LifecycleCleanup, tr.LifecycleOther), w5)
	row("M5.Transition cancellations", fmt.Sprintf("| `transition_cancellations` | %d | %d |", tr.TransitionCancellations, tr.TransitionCancellations), w5)
	row("W5⁗ open holds", "| open holds | `0 0 0 0 0 0`; node holds 0 | 0 |", w5)
	row("W5⁗ boot", fmt.Sprintf("- lab02's boot stays `%s`.", short(in.BootID)), w5)
	return out
}

// TestM5W3ppppW5ppppRecordedValues binds every W3⁗, W4⁗ and W5⁗ value of
// the W2⁗ reinstall to the window reports they were copied from.
func TestM5W3ppppW5ppppRecordedValues(t *testing.T) {
	w3, w4, w5 := w3ppppW5ppppReports(t)
	for _, p := range m5W3ppppW5ppppProblems(InstallM520261204, w3, w4, w5) {
		t.Error(p)
	}
	if CurrentM5 != InstallM520261204 || len(CurrentM5.M5.Pending) != 0 {
		t.Fatal("the bound installation is the W2⁗ reinstall, with nothing pending")
	}
	// The guard passes: plan and apply go on to their own checks.
	useInstall(t, InstallM520261204)
	if err := m5Unpinned(); err != nil {
		t.Fatalf("the filled W2⁗ installation refused: %v", err)
	}
}

// TestM5W3ppppW5ppppRecordedValuesCatchMutations: changing any one W3⁗, W4⁗
// or W5⁗ value (to the likeliest copy errors: the W2‴ install's value, a
// neighbour's hash, the A5 source bytes, the receipt without its final
// newline, the first install's counts) is caught.
func TestM5W3ppppW5ppppRecordedValuesCatchMutations(t *testing.T) {
	w3, w4, w5 := w3ppppW5ppppReports(t)
	p3 := InstallM520261130.M5
	for name, mutate := range map[string]func(s *M5Spec){
		"DeliveryStage W2‴":         func(s *M5Spec) { s.DeliveryStage = p3.DeliveryStage },
		"DeliveryStage day":         func(s *M5Spec) { s.DeliveryStage = LabRoot + "/m5-delivery-ec0c3532-20261205" },
		"DeliveryStage stand-in":    func(s *M5Spec) { s.DeliveryStage = InstallM520261127.M5.DeliveryStage },
		"FaultCheckpoint W3‴":       func(s *M5Spec) { s.FaultCheckpoint = p3.FaultCheckpoint },
		"FaultCheckpoint resume":    func(s *M5Spec) { s.FaultCheckpoint = w3ppppResume },
		"FaultCheckpoint successor": func(s *M5Spec) { s.FaultCheckpoint = w5ppppSuccessor },
		"FaultOwner W3‴":            func(s *M5Spec) { s.FaultOwner = p3.FaultOwner },
		"FaultOwner machine":        func(s *M5Spec) { s.FaultOwner = w3ppppMachine },
		"Fault swapped":             func(s *M5Spec) { s.FaultCheckpoint, s.FaultOwner = s.FaultOwner, s.FaultCheckpoint },
		"FaultState":                func(s *M5Spec) { s.FaultState = LabRoot + "/m5-g4-fault-2" },
		"FaultSettled":              func(s *M5Spec) { s.FaultSettled = []FaultRecord{{s.FaultCheckpoint, s.FaultOwner}} },
		"HandoffStage W2‴":          func(s *M5Spec) { s.HandoffStage = p3.HandoffStage },
		"HandoffStage stand-in":     func(s *M5Spec) { s.HandoffStage = InstallM520261127.M5.HandoffStage },
		"HandoffWork":               func(s *M5Spec) { s.HandoffWork = "h2" },
		"HandoffToolSHA256":         func(s *M5Spec) { s.HandoffToolSHA256 = strings.Repeat("4", 64) },
		"HandoffConfigSHA256 W4‴":   func(s *M5Spec) { s.HandoffConfigSHA256 = p3.HandoffConfigSHA256 },
		"HandoffConfigSHA256":       func(s *M5Spec) { s.HandoffConfigSHA256 = s.HandoffReceiptSHA256 },
		"HandoffReceiptSHA256 W4‴":  func(s *M5Spec) { s.HandoffReceiptSHA256 = p3.HandoffReceiptSHA256 },
		"HandoffReceiptSHA256":      func(s *M5Spec) { s.HandoffReceiptSHA256 = s.HandoffConfigSHA256 },
		"HandoffReceipt no newline": func(s *M5Spec) { s.HandoffReceiptSHA256 = w4ppppReceiptNoNewl },
		"TargetNodeUnit A5":         func(s *M5Spec) { s.TargetNodeUnitSHA256 = w3ppppNodeUnitA5 },
		"TargetNodeUnit W4‴":        func(s *M5Spec) { s.TargetNodeUnitSHA256 = p3.TargetNodeUnitSHA256 },
		"Target units swapped": func(s *M5Spec) {
			s.TargetNodeUnitSHA256, s.TargetHelperUnitSHA256 = s.TargetHelperUnitSHA256, s.TargetNodeUnitSHA256
		},
		"TargetHelperUnit A5":    func(s *M5Spec) { s.TargetHelperUnitSHA256 = w4ppppHelperUnitA5 },
		"TargetHelperUnit W4‴":   func(s *M5Spec) { s.TargetHelperUnitSHA256 = p3.TargetHelperUnitSHA256 },
		"TargetPreflight A5":     func(s *M5Spec) { s.TargetPreflightSHA256 = w4ppppPreflightA5 },
		"TargetPreflight W4‴":    func(s *M5Spec) { s.TargetPreflightSHA256 = p3.TargetPreflightSHA256 },
		"TargetPreflight":        func(s *M5Spec) { s.TargetPreflightSHA256 = s.TargetPreflightSHA256[:63] + "3" },
		"HelperA":                func(s *M5Spec) { s.HelperA = p3.HelperA },
		"HelperB":                func(s *M5Spec) { s.HelperB = p3.HelperB },
		"Transition first":       func(s *M5Spec) { s.Transition = m5SuccessTransition },
		"Transition checkpoints": func(s *M5Spec) { s.Transition.Checkpoints = 3 },
		"Transition not retired": func(s *M5Spec) { s.Transition.CheckpointsNotRetired = 1 },
		"Transition attempts":    func(s *M5Spec) { s.Transition.ResumeAttempts = 2 },
		"Transition retirements": func(s *M5Spec) { s.Transition.ResumeRetirements = 2 },
		"Transition disposals":   func(s *M5Spec) { s.Transition.ResumeDisposals = 0 },
		"Transition transitions": func(s *M5Spec) { s.Transition.TransitionAttempts = 2 },
		"Transition preparation": func(s *M5Spec) { s.Transition.PreparationsUnexpired = 1 },
		"Transition lifecycle":   func(s *M5Spec) { s.Transition.LifecycleOther = 1 },
		"Transition canceled":    func(s *M5Spec) { s.Transition.TransitionCancellations = 1 },
		"Transition owner obs":   func(s *M5Spec) { s.Transition.OwnerObservationsOpen = 1 },
		"Pending again": func(s *M5Spec) {
			s.Pending = []PendingValue{{"M5.Transition", "W5⁗ I-K", "pending again"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			in := copyInstallation(InstallM520261204)
			mutate(in.M5)
			if len(m5W3ppppW5ppppProblems(in, w3, w4, w5)) == 0 {
				t.Fatalf("mutant %s passed", name)
			}
		})
	}
	if p := m5W3ppppW5ppppProblems(InstallM520261204, w3, w4, w5); len(p) != 0 {
		t.Fatalf("a mutant changed the bound installation: %v", p)
	}
}

// m5W6RevokeProblems lists where W6's M5-H7 revoke target is not the bound
// installation's node (rv925: the runbook's M5-H7 row still named the W2‴
// install's e3165992…, which M-D.2 revoked). The row's --node and --confirm
// must both be in's ReservedNodeID, exactly once; the W6 section (runbook M,
// up to M-A) and the G10 payloads must not name an earlier installation's
// node; and in's node is none of them.
func m5W6RevokeProblems(in *Installation, earlier []*Installation, runbook string, payloads map[string]string) []string {
	var out []string
	i := strings.Index(runbook, "### M. Teardown (window W6)\n")
	j := strings.Index(runbook, "\n### M-A. ")
	if i < 0 || j < i {
		return []string{"the runbook has no W6 section (### M. … ### M-A.)"}
	}
	section := runbook[i:j]
	var rows []string
	for _, l := range strings.Split(section, "\n") {
		if strings.HasPrefix(l, "| **M5-H7** |") {
			rows = append(rows, l)
		}
	}
	if len(rows) != 1 {
		return append(out, fmt.Sprintf("the W6 section has %d M5-H7 rows, want 1", len(rows)))
	}
	m := regexp.MustCompile(`--node ([0-9a-f]{32}) --confirm ([0-9a-f]{32})`).FindAllStringSubmatch(rows[0], -1)
	if len(m) != 1 || m[0][1] != in.ReservedNodeID || m[0][2] != in.ReservedNodeID {
		out = append(out, fmt.Sprintf("the M5-H7 row revokes %v, want exactly --node %s --confirm %s", m, in.ReservedNodeID, in.ReservedNodeID))
	}
	if strings.Count(rows[0], "user node-revoke ") != 1 {
		out = append(out, "the M5-H7 row must revoke exactly once")
	}
	if !strings.Contains(rows[0], "`InstallM5"+strings.TrimPrefix(in.Name, "m5-")+".ReservedNodeID`") {
		out = append(out, "the M5-H7 row does not name the bound installation's ReservedNodeID")
	}
	for _, e := range earlier {
		if e.ReservedNodeID == in.ReservedNodeID {
			out = append(out, fmt.Sprintf("the bound node %s is %s's, already revoked", in.ReservedNodeID, e.Name))
		}
		if strings.Contains(section, e.ReservedNodeID) {
			out = append(out, fmt.Sprintf("the W6 section names %s's node %s", e.Name, e.ReservedNodeID))
		}
		for name, text := range payloads {
			if strings.Contains(text, e.ReservedNodeID) || strings.Contains(text, e.ReservedNodeID[:8]) {
				out = append(out, fmt.Sprintf("%s names %s's node %s", name, e.Name, e.ReservedNodeID[:8]))
			}
		}
	}
	if !strings.Contains(runbook, "- W6's M5-H7 revoke target: the W2⁗ install's node `"+in.ReservedNodeID[:8]+"…`") {
		out = append(out, "the REV_S5 dependent values do not name W6's revoke target")
	}
	return out
}

func m5W6RevokeInputs(t *testing.T) (earlier []*Installation, runbook string, payloads map[string]string) {
	t.Helper()
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	payloads = map[string]string{}
	for _, n := range []string{"teardown-stage.sh", "teardown-run.sh", "teardown-observe.sh"} {
		payloads[n] = read("../../scripts/lab/m5_lab02/" + n)
	}
	return []*Installation{InstallM520261120, InstallM520261122, InstallM520261127, InstallM520261130},
		read("../../docs/runbooks/m5-lab02-installed-transition.md"), payloads
}

// TestM5W6RevokeTargetIsTheBoundNode: W6 revokes the W2⁗ install's node
// 4ba417f7… (CurrentM5.ReservedNodeID, which r4's plan binds through the CP
// node row and revoked.json) exactly once, and no W6 path names an earlier
// installation's node: e3165992… (M-D.2), 0eabb6ed… (M-C), 4f11d9de… (M-B)
// or d4d897ac… (M-A.2), each already revoked.
func TestM5W6RevokeTargetIsTheBoundNode(t *testing.T) {
	earlier, runbook, payloads := m5W6RevokeInputs(t)
	if CurrentM5.ReservedNodeID != "4ba417f76dbd9104c07deb8793d80490" {
		t.Fatalf("CurrentM5's node %s is not the W2⁗ install's", CurrentM5.ReservedNodeID)
	}
	for _, p := range m5W6RevokeProblems(CurrentM5, earlier, runbook, payloads) {
		t.Error(p)
	}
	// Mutants: the W2‴ node back in the row (both or either flag), in a
	// payload, or as the bound node; a second revoke.
	w2ppp := InstallM520261130.ReservedNodeID
	row := "--node " + CurrentM5.ReservedNodeID + " --confirm " + CurrentM5.ReservedNodeID
	for name, c := range map[string]struct {
		in      *Installation
		runbook string
		payload string
	}{
		"row W2‴ node":      {CurrentM5, strings.Replace(runbook, row, "--node "+w2ppp+" --confirm "+w2ppp, 1), ""},
		"row W2‴ --node":    {CurrentM5, strings.Replace(runbook, row, "--node "+w2ppp+" --confirm "+CurrentM5.ReservedNodeID, 1), ""},
		"row W2‴ --confirm": {CurrentM5, strings.Replace(runbook, row, "--node "+CurrentM5.ReservedNodeID+" --confirm "+w2ppp, 1), ""},
		"row twice":         {CurrentM5, strings.Replace(runbook, row, row+` then "$V" user node-revoke `+row, 1), ""},
		"payload W2‴ node":  {CurrentM5, runbook, "NODE=" + w2ppp + "\n"},
		"bound W2‴ node": {func() *Installation {
			c := copyInstallation(CurrentM5)
			c.ReservedNodeID = w2ppp
			return c
		}(), runbook, ""},
	} {
		t.Run(name, func(t *testing.T) {
			p := map[string]string{}
			for k, v := range payloads {
				p[k] = v
			}
			p["teardown-run.sh"] += c.payload
			if len(m5W6RevokeProblems(c.in, earlier, c.runbook, p)) == 0 {
				t.Fatalf("mutant %s passed", name)
			}
		})
	}
}
