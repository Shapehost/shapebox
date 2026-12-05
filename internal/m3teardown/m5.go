package m3teardown

// Revision r4 (gap G10 of docs/runbooks/m5-lab02-installed-transition.md):
// the teardown of the M5 installed-transition installation on lab02, made by
// scripts/lab/m5_lab02_install.py (G3) and then changed on the same boot by
// the helper handoff A -> B (H.2, scripts/lab/checkpoint_transition_handoff.py)
// and the checkpoint transition lifecycle (E-K). What r4 adds to r3:
//
//   - the lab filesystem (data-fs): a fully allocated XFS image on lab02's data
//     XFS, loop-mounted rw,prjquota at the installer data_dir. Its contents
//     (installer journal, node state, forwarding journal, runtime workspace)
//     are copied into the data anchor and verified before the filesystem is
//     unmounted; the loop device is detached only after its backing file is
//     checked, the image is removed only once no loop device holds it, and
//     the freed space must return to the data XFS, which is never unmounted;
//   - the handoff: the node and helper units and preflight.json are accepted
//     only as the handoff receipt's exact target bytes, over exactly the
//     bytes the installer recorded, and the target release directory is
//     accepted only as the handoff wrote it (0555);
//   - the transition lifecycle: a transition-aware workspace drain, database
//     checks over the checkpoint_transition_* and resume retirement/disposal
//     rows, and a helper that must close cleanly after the transition (the
//     settled shutdown of #498; any exit but status 0 is refused);
//   - the G4 fault records (the proof's and each settled earlier attempt's,
//     all cleared; project 46104 absent), the delivery and
//     handoff work directories (archived), and the revoked node (#472: exit
//     77 leaves the unit inactive, revoked.json in the node state).
//
// Five M5 installations are known, and abandon bindings of the first
// four. InstallM520261120 is the first install
// (W2, 21 November). W3c stuck it at F.4, and the abandon mode tore it down
// (M-A, 22 November, InstallM5W3cAbandon). It is kept unchanged as a record
// and is never pinned. InstallM520261204 is the W2⁗ reinstall from release
// A5 (REV_S5 step 8, 4 December) that the command binds (CurrentM5) since
// REV_S5 step 9; its D values are the observed ones, and since the W6 r4 pin
// PR (REV_S5 step 13) so are its W3⁗-W5⁗ values: nothing is pending, so plan
// and apply go on to their own checks. InstallM520261130 is the W2‴ reinstall from release
// A4 (REV_S4 step 8, 30 November), which the command bound from REV_S4 step
// 9 until then; W5‴ stuck it at I.5, M-D tore it down (the w5ppp-i5 abandon
// shape), and it is now a record. InstallM520261127 is the W2″ reinstall from release
// A3 (REV_S3 step 8, 27 November), which the command bound from REV_S3 step
// 9 until then; W3″ stuck it at E.4, M-C tore it down (the w3pp-e4 abandon
// shapes), and it is now a record. InstallM520261122 is the W2′ reinstall
// from release A2 (REV_S2 re-freeze step 8, 22 November), which the command
// bound before that and which is a record too. Its values below are the observed ones: D from the W2′ report
// (docs/reports/m5-lab02-w2p-2026-11-22.md), the releases from the W1′
// report, and, since the first part of the W6 r4 pin PR, the proof's G4
// record and the re-sealed delivery stage from W3′
// (m5-lab02-w3p-2026-11-22.md) and the seven handoff values from W4
// (m5-lab02-w4-2026-11-22.md). Only W5's transition counts are still listed
// in M5Spec.Pending. plan and apply refuse while it is, so a binary built
// from these values can tear down nothing on the success path. W5 stopped at
// I.2 (the preflight-digest defect, PR #583), so the counts are never
// filled: the M-B teardown runs the abandon mode over InstallM5W5Abandon,
// this installation with W5's exact end state (m5_abandon.go).

import (
	"fmt"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

// M5Spec is everything r4 binds beyond the r3 Installation fields.
type M5Spec struct {
	// Pending names every value a later window still has to give. Plan
	// refuses while it is not empty; each listed field holds a stand-in
	// (standIn, or for the transition counts the runbook's expected success
	// path), and no other field may (TestM5PendingValuesAreTheOnlyStandIns).
	Pending []PendingValue

	// The lab filesystem (data-fs). ImageDir and the mount point
	// (Layout.RuntimeRoot) are direct children of DataRoot, root 0700,
	// journalled by data-fs; both are removed. LoopDevice is the device the
	// data-fs receipt and journal recorded.
	ImageDir     string
	Image        string
	ImageBytes   int64
	LoopDevice   string
	FSLabel      string
	SharedSource string
	// LabMountID is the lab filesystem's mount ID the data-fs receipt
	// recorded (and the installer plan's snapshot); DataMountID and
	// DataDevice are the data XFS's (the receipt's image_filesystem). The
	// same boot keeps all three; plan requires the receipt and the live
	// mounts to equal them.
	LabMountID  string
	DataMountID string
	DataDevice  string
	// CandidateName is the minimal candidate whose two images data-fs copied
	// onto the lab filesystem (pinned in the receipt; verified, not copied
	// into the archive).
	CandidateName string
	RootSHA256    string
	DataSHA256    string
	KernelSHA256  string

	// Release A (installed) and B (handoff target) node-agents.
	HelperA string
	HelperB string

	// The handoff (runbook H.1/H.2): stage, run name, sealed tool, staged
	// config and the target bytes it installed.
	HandoffStage           string
	HandoffWork            string
	HandoffToolSHA256      string
	HandoffConfigSHA256    string
	HandoffReceiptSHA256   string
	TargetNodeUnitSHA256   string
	TargetHelperUnitSHA256 string
	TargetPreflightSHA256  string

	// The delivery stage (runbook F.0) and the G4 fault record (F.2/F.3).
	DeliveryStage      string
	DeliveryToolSHA256 string
	FaultState         string
	FaultCheckpoint    string
	FaultOwner         string
	// FaultSettled are the records of earlier F.3 attempts whose fault was
	// cleared before the helper's claim and whose machine was settled by
	// stop and checkpoint-delete (stop table, "F.3 resume launched (fault
	// missed)"). Each must be cleared exactly like the proof's record; it is
	// never the proof's checkpoint.
	FaultSettled []FaultRecord

	// Transition is the exact lifecycle the CP database must show (the
	// success path E -> K of the runbook).
	Transition TransitionState

	// Abandon, when set, is the one unsettled shape the abandon mode tears
	// down instead of the success path (m5_abandon.go). The handoff fields
	// are then empty: no handoff ran.
	Abandon *AbandonSpec

	// ConsoleTail: the installation's helper (release A5 and B5, REV_S5)
	// keeps the CKP-12 guest console tail under HelperConsoleRoot, which r4
	// archives and removes (runbook N1, REV_S5 step 9; m5_console.go). false
	// for every installation of an earlier release, whose helper has none.
	ConsoleTail bool

	// StagedVMCTL: step 03 runs the vmctl staged beside r4 (StagedVMCTL,
	// m5_staged_vmctl.go), pinned by plan's --vmctl-sha256, instead of the
	// installed release's. Only the W2⁗ install (the W6 resume after the
	// M.3 drain refusal); false for every record, whose step 03 ran or
	// would run the installed vmctl.
	StagedVMCTL bool
}

// PendingValue is one installation value only a later window gives: Field is
// its Go path in the Installation ("M5.FaultCheckpoint"), Window the runbook
// window and step, Source the evidence line the r4 pin PR copies it from.
type PendingValue struct {
	Field  string
	Window string
	Source string
}

// FaultRecord names one G4 fault record directory <FaultState>/<Checkpoint>
// and the fleet owner its record names (fault-quota-set.sh).
type FaultRecord struct {
	Checkpoint string
	Owner      string
}

const (
	// G4Project is the G4 fault's XFS project ID (#483); it must be absent
	// from the lab filesystem before the teardown unmounts it.
	G4Project = 46104
	// labArchiveMaxBytes bounds the copy of the lab filesystem into the data
	// anchor (installer journal, node state, forwarding journal, workspace
	// journals; the candidate images are verified, not copied).
	labArchiveMaxBytes = 1 << 30
	// freedSlackBytes is what the data XFS may hold back of the image's
	// blocks after the unlink (log and metadata, concurrent unrelated writes).
	freedSlackBytes = 256 << 20
	labFSDir        = "lab-fs"
	labFSPartial    = "lab-fs.partial"
)

// m5Layout is the G3 tool's layout (scripts/lab/m5_lab02_install.py).
var m5Layout = &Layout{
	Label:        "M5",
	InstallState: "/var/lib/agents-cloud-m5-install",
	CADir:        "/var/lib/agents-cloud-m5-ca",
	ForwardHome:  "/var/lib/agents-cloud-m5-forward",
	SSHDFragment: "/etc/ssh/sshd_config.d/40-agents-cloud-m5-forward.conf",
	ForwardUser:  "ac-m5-forward",
	// useradd --system allocated the highest free system ID: the 999/988 r3
	// freed (W2 route-account receipt 20701c38…, 21 November).
	ForwardUID:     999,
	ForwardGID:     988,
	RuntimeRoot:    DataRoot + "/m5-desktop-runtime",
	NodeState:      DataRoot + "/m5-desktop-runtime/service-agent",
	ServiceJournal: DataRoot + "/m5-desktop-runtime/service-install",
	NetworkJournal: DataRoot + "/m5-desktop-runtime/service-network",
	ToolName:       "m5_lab02_install.py",
	ToolTestName:   "test_m5_lab02_install.py",
	KeyName:        "m5-forward.pub",
	KeyComment:     "m5-forward",
	DBPrefix:       "ac_m5_",
}

// standIns records every stand-in value standIn made, by value, with its tag.
var standIns = map[string]string{}

// standIn is a recognisable stand-in for a value only a later window gives
// (listed in M5Spec.Pending); n > 0 keeps its first n characters.
func standIn(tag string, n int) string {
	v := digest([]byte("PENDING m5 " + tag))
	if n > 0 {
		v = v[:n]
	}
	standIns[v] = tag
	return v
}

// standInPath records a stand-in path (its final name needs a later window).
func standInPath(tag, path string) string {
	standIns[path] = tag
	return path
}

// m5SuccessTransition is the runbook's success path over the whole run, the
// count r4 expects after a successful W5 (runbook M.0, "Expected database
// counts"). Rows by step:
//
//	checkpoints           3: W3b's bd04633b (E.4, retired by W3c's S.3
//	                         checkpoint-delete), W3c's source (E.4) and the
//	                         successor (K.1 suspend)
//	resume_attempts       4: W3b's launched 1e58894a; W3c's F.3 resume; the I.4
//	                         admission (it inserts the transition's resume
//	                         attempt, checkpoint_transition_admission.go:188);
//	                         the K.1 ordinary resume of the successor
//	resume_retirements    1: F.4 (never launched)
//	resume_disposals      1: F.5
//	transition_attempts   1: I.4
//	lifecycle collection  1: K.2; cleanup 1: K.3; other 0
//	preparations          1: I.2 (one more per earlier chain that reached the
//	                         CP prepare and stopped before admission)
//	ordinary disposals    0: no ordinary recovery on the success path
var m5SuccessTransition = TransitionState{
	Checkpoints: 3, ResumeAttempts: 4, ResumeRetirements: 1, ResumeDisposals: 1,
	TransitionAttempts: 1, LifecycleCollection: 1, LifecycleCleanup: 1, Preparations: 1,
}

// InstallM520261120 is the first M5 installed-transition installation: W2's
// install (D, 21 November) and the W3/W3b delivery stage and settled G4
// record, with the W3c, W4 and W5 values pending (M5Spec.Pending). Its name,
// stage and data anchor keep r4's own "20261120" identifiers: they name no
// install fact, and the staged teardown payloads (G10 rows) use them.
//
// It is a historical record. W3c never reached W4, so its pending values are
// never filled. The M-A abandon teardown (InstallM5W3cAbandon, derived from
// it) archived it into the "m5-20261120" anchors and stage on lab02, and
// those still exist. The W2′ reinstall is InstallM520261122.
var InstallM520261120 = &Installation{
	Name: "m5-20261120",
	// W2: every journalled command ran on 21 November, 10:46:07-10:49:11Z
	// (line 2 of each <install dir>/<command>/output.txt: the guest clock
	// install-tool.sh printed just before it ran the tool). plan-review and
	// apply-verify are read-only. The journal hash was not observed (no pinned
	// payload prints it): the line sequence, this window, the command starts
	// and the five full receipt hashes bind it, with JournalPrefix empty
	// (decided in the W2 review, PR #529); M.3 records the printed hash.
	Day:         "2026-11-21",
	JournalFrom: "10:46:00",
	JournalTo:   "10:50:00",
	CommandStarts: map[string]string{
		"data-fs":       "10:46:07",
		"route-account": "10:46:41",
		"cp-prepare":    "10:47:26",
		"cp-start":      "10:47:42",
		"node-prepare":  "10:49:09",
	},
	// The runbook's precondition boot; the data-fs receipt names it.
	BootID:         "d7a1d856-0f6c-4926-9782-064907e41b68",
	ReservedNodeID: "d4d897aca240313ebe2c3c7a0cba4947",
	DatabaseName:   "ac_m5_bb603515607b",
	DatabaseRole:   "ac_m5_b371e9fb94ee",
	Stage:          LabRoot + "/m5-teardown-20261120",
	// The G3 tool at its pin (the G3 pin PR #527, sealed by W2's
	// install-seal); W2 uploaded only the tool and the key, so the test file
	// is absent from ToolDir (its rule is Optional) and stays at its pin.
	ToolDir:        LabRoot + "/m5-install-273c19d5-20261121",
	ToolSHA256:     "273c19d54d901aacd29976558852251e2fbe75d37c37bad07a6d04bdaaa604a3",
	ToolTestSHA256: "dc544891b713d1f51d4eb4e3f07da978d6af16ff2c88bdc99a5242d274fd7eff",
	// install-seal.sh makes every uploaded file root 0400.
	ToolKeyMode:   0o400,
	ToolKeySHA256: "c3acec23c3f171e06c03f94801687c9fe5bf413e0e4d0286f9c7d26e339f9b7d",
	TicketSource:  LabRoot + "/m5-install-273c19d5-20261121/node.ticket",
	// Release A (REV_S 188b31a0): cp-prepare and node-prepare.
	CPUnitSHA256:       "6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696",
	ControlPlaneSHA256: "bc7b83b4a2fc6769334efb6ece81a563124fbeb7787b18f42c5c325c4304ee77",
	VMCTLSHA256:        "68c46778c87143c8bafbb88ffc6477931beb5b5f4ea56eba61df21238f8f79d4",
	NodeAgentSHA256:    "d9784ab021194f6563b5597d3b3e303368259e714e4482d31ea629a258912a8b",
	FirecrackerSHA256:  "9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61",
	JailerSHA256:       "86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33",
	// = route-account's fragment_sha256 5be9bc98… (TestM5W2Values).
	FragmentSHA256: digest([]byte(fragmentText("M5", "ac-m5-forward"))),
	// The service-plan.json file hash (PLAN_SHA), as 19 November's.
	ServicePlanPrefix:   "d4782564ed8a6cc6ac7bf048314cb5d2ea3d85405967570da8ddb8ad3d24539f",
	AuthorizedKeyPrefix: "20851fbd61725793a4ff5b85cb0e213213b763ee234f4ab1c0df084717761c86",
	ReceiptPrefixes: map[string]string{
		"data-fs":       "d33a86afab3445f1b01abdde8800871c4b998037ad701dd0baf7d6af72b22fe1",
		"route-account": "20701c38a0373c586c20dce03fcc244c404000dd170b08de05d1cce48e2343b3",
		"cp-prepare":    "93b9b7a937f54382f5bc2cf8c789a70aaf38e843582447858157071ba9502f64",
		"cp-start":      "a58663984b9df9eb5e51def412e0803d48c88e1ef8feae5abc031f2ebfe803b1",
		"node-prepare":  "c6b5953e6f7c98478cc656f0c8ccf8ecdc6eeb0abaa15c2cdf39025892b60d74",
	},
	// route-account: ssh_service_was active, reloaded.
	SSHActive:           true,
	RelayProjectPercent: 50,
	Inputs: []string{
		LabRoot + "/release-m3-188b31a0-20261121",     // release A (REV_S 188b31a0, W1 C.2)
		LabRoot + "/release-m3-da882443-20261121",     // release B (REV_T da882443, W1 C.2)
		DataRoot + "/linux-images/candidate-aXSTmFd4", // minimal candidate (W1; data-fs source_candidate)
		LabRoot + "/release-v1.16.0-x86_64",           // Firecracker and jailer
	},
	Layout: m5Layout,
	M5: &M5Spec{
		Pending: []PendingValue{
			// W3c's F.2 set (19:32:42Z) and F.3 clear (21:43:55Z, record=cleared)
			// observed checkpoint 077b6672858411256e5e3d12f378115d, owner
			// a65ea46dedfccf296f11b17457b31699. W3c stopped at F.4 (retirement
			// bab47c9f admitted, not executed: escalation), so whether that record
			// stays the proof's or becomes a second settled one (a rerun from E)
			// is decided by the escalation; the pin PR copies the outcome.
			{"M5.FaultCheckpoint", "W3c F.2", "fault-quota-set.sh MODE=apply line 3 checkpoint= of the F.3 proof's record (W3c: 077b6672…, pending the F.4 escalation)"},
			{"M5.FaultOwner", "W3c F.2", "fault-quota-set.sh MODE=apply line 3 owner= of the same record (W3c: a65ea46d…)"},
			{"M5.HandoffStage", "W4 H.1", "handoff-stage.sh WHAT=dir: /opt/agents-cloud-lab/m5-handoff-407fc408-<DAY of W4>"},
			{"M5.HandoffWork", "W4 H.2", "handoff-run.sh WORK= (the runbook's H.2 uses WORK=handoff)"},
			{"M5.HandoffConfigSHA256", "W4 H.1", "handoff-stage.sh WHAT=seal handoff_config_sha256 (CONFIG_SHA)"},
			{"M5.HandoffReceiptSHA256", "W4 H.2", "sha256 of runs/<WORK>/handoff.json (the handoff receipt, receipt_stage=completed)"},
			{"M5.TargetNodeUnitSHA256", "W4 H.1", "handoff-stage.sh WHAT=seal target_node_unit_sha256 (NODE_UNIT_B)"},
			{"M5.TargetHelperUnitSHA256", "W4 H.1", "handoff-stage.sh WHAT=seal target helper unit sha256"},
			{"M5.TargetPreflightSHA256", "W4 H.1", "handoff-stage.sh WHAT=seal target_preflight sha256"},
			{"M5.Transition", "W5 I-K", "observe-holds.sh / the CP rows after K.3: the expected success path is m5SuccessTransition"},
		},
		ImageDir:     DataRoot + "/lab-m5-workspace-fs",
		Image:        DataRoot + "/lab-m5-workspace-fs/workspace.xfs",
		ImageBytes:   65536 << 20,
		LoopDevice:   "/dev/loop1",
		FSLabel:      "ac-m5-ws",
		SharedSource: "/dev/vdb",
		// data-fs: mount_id 62; image_filesystem /dev/vdb at DataRoot,
		// device 253:16, mount ID 46.
		LabMountID:    "62",
		DataMountID:   "46",
		DataDevice:    "253:16",
		CandidateName: "candidate-aXSTmFd4",
		RootSHA256:    "5b763472c8c33b758b2d78b9ae3589921b061b3d0d514c0e5c3117f86aee8521",
		DataSHA256:    "93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17",
		KernelSHA256:  "e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2",

		// HELPER_A (node-prepare node_agent_sha256) and HELPER_B (release B's
		// node-agent, W1; reproduced cold in the REV_T audit, PR #512). H.2
		// installs B; its receipt must name these two.
		HelperA:                "d9784ab021194f6563b5597d3b3e303368259e714e4482d31ea629a258912a8b",
		HelperB:                "b2aab4a4ea0c082f595275adee928d16d6176ebe6c9af66008fadbf181b0f4b9",
		HandoffStage:           standInPath("handoff stage (W4 day)", LabRoot+"/m5-handoff-407fc408-20261120"),
		HandoffWork:            standInPath("handoff work", "h2"),
		HandoffToolSHA256:      "407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff",
		HandoffConfigSHA256:    standIn("handoff config", 0),
		HandoffReceiptSHA256:   standIn("handoff receipt", 0),
		TargetNodeUnitSHA256:   standIn("target node unit", 0),
		TargetHelperUnitSHA256: standIn("target helper unit", 0),
		TargetPreflightSHA256:  standIn("target preflight", 0),

		// W3b F.0 (21 November): sealed, unused, reused by W3c (DAY_D 20261121).
		DeliveryStage:      LabRoot + "/m5-delivery-ec0c3532-20261121",
		DeliveryToolSHA256: "ec0c353235ebdd73622ef86751b37d267cc01f45b504bf30b7af290e8a66b814",
		FaultState:         LabRoot + "/m5-g4-fault",
		FaultCheckpoint:    standIn("checkpoint", 32),
		FaultOwner:         standIn("owner", 32),
		// W3b (21 November): the fault on checkpoint bd04633b was cleared
		// before the claim and the resume launched; the record is cleared
		// and the machine is settled by stop and checkpoint-delete
		// (runbook "W3 rerun after the missed fault"). These are observed
		// values.
		FaultSettled: []FaultRecord{{Checkpoint: "bd04633b65bb4f867418af627356ca3b", Owner: "8f361c2ee9ed1fe61c872cf6a80e5748"}},

		// Pending W5: the runbook's success path (m5SuccessTransition). The
		// r4 pin PR copies the observed counts; if they differ from this,
		// the difference is a finding to explain before the pin, not a
		// value to copy silently.
		Transition: m5SuccessTransition,
	},
}

// m5RerunSuccessTransition is the runbook's success path over the W2′
// reinstall's own database ac_m5_77b353e6872a. That database is fresh, so
// m5SuccessTransition's W3b rows (checkpoint bd04633b, resume 1e58894a) are
// not in it. Rows by step:
//
//	checkpoints           2: W3′'s source c7fdb796… (E.4) and the successor
//	                         (K.1 suspend)
//	resume_attempts       3: W3′'s F.3 resume cc7e8370…; the I.4 admission (it
//	                         inserts the transition's resume attempt,
//	                         checkpoint_transition_admission.go:188); the K.1
//	                         ordinary resume of the successor
//	resume_retirements    1: F.4 e1f688a6… (W3′: one execution, completed)
//	resume_disposals      1: F.5 d659864b… (W3′: one execution, completed)
//	transition_attempts   1: I.4
//	lifecycle collection  1: K.2; cleanup 1: K.3; other 0
//	preparations          1: I.2 (one more per earlier chain that reached the
//	                         CP prepare and stopped before admission)
//	ordinary disposals    0: no ordinary recovery on the success path
var m5RerunSuccessTransition = TransitionState{
	Checkpoints: 2, ResumeAttempts: 3, ResumeRetirements: 1, ResumeDisposals: 1,
	TransitionAttempts: 1, LifecycleCollection: 1, LifecycleCleanup: 1, Preparations: 1,
}

// InstallM520261122 is the W2′ reinstall (REV_S2 re-freeze step 8: part D on
// 22 November, from release A2 = REV_S2 49a1a075). Every value from D, and
// release A2/B2 from W1′, is the observed one (TestM5W2pRecordedValues), and
// so is every W3′ and W4 value (TestM5W3pW4RecordedValues: the first part of
// the W6 r4 pin PR, copied from the raw evidence). The W5 transition counts
// are pending (M5Spec.Pending).
//
// Its Name, and so its anchors and its Stage, are new ("20261122"): the M-A
// teardown of the first install used the "20261120" ones, and they are still on
// lab02 (an anchor or a used stage is never reused). The G10 payloads name
// this Stage since the M-B PR (TestM5PayloadsNameTheStageOnlyOncePinned).
// W5 stopped at I.2, so Pending is never emptied here: the install is torn
// down by the abandon mode instead (InstallM5W5Abandon, runbook M-B).
var InstallM520261122 = &Installation{
	Name: "m5-20261122",
	// W2′: every journalled command ran on 22 November, 15:02:41-15:06:09Z
	// (line 2 of each <install dir>/<command>/output.txt: the guest clock
	// install-tool.sh printed just before it ran the tool). plan-review and
	// apply-verify are read-only. As in W2, no pinned payload printed the
	// journal hash. The line sequence, this window, the command starts and
	// the five full receipt hashes bind it, with JournalPrefix empty (M.0).
	Day:         "2026-11-22",
	JournalFrom: "15:02:00",
	JournalTo:   "15:07:00",
	CommandStarts: map[string]string{
		"data-fs":       "15:02:41",
		"route-account": "15:03:06",
		"cp-prepare":    "15:04:02",
		"cp-start":      "15:04:23",
		"node-prepare":  "15:06:07",
	},
	// The same boot as W2 and M-A (the data-fs receipt names it).
	BootID:         "d7a1d856-0f6c-4926-9782-064907e41b68",
	ReservedNodeID: "4f11d9de8b85b2f0cf620a6014facd66",
	DatabaseName:   "ac_m5_77b353e6872a",
	DatabaseRole:   "ac_m5_0e7cff70c615",
	Stage:          LabRoot + "/m5-teardown-20261122",
	// The G3 tool at its step-7 pin (TOOL_SHA, pins PR #570), sealed by
	// W2′'s install-seal. W2′ uploaded only the tool and the key, so the test
	// file is absent from ToolDir (its rule is Optional) and stays at its pin.
	ToolDir:        LabRoot + "/m5-install-a2f00b25-20261122",
	ToolSHA256:     "a2f00b25fd185b6e453cea99f34e240d7a7698f68fd4b15cf8ce6599b5f88966",
	ToolTestSHA256: "43dc5494360289b6c09868657efac59128118ab08d7494292d733893a621c239",
	// install-seal.sh makes every uploaded file root 0400. The key is W2′'s
	// new one.
	ToolKeyMode:   0o400,
	ToolKeySHA256: "ec30286e54b9ababfb60a8b19b4897c8736822b1f17d7706e58221c69c4fb08b",
	TicketSource:  LabRoot + "/m5-install-a2f00b25-20261122/node.ticket",
	// Release A2 (REV_S2 49a1a075): cp-prepare and node-prepare. The CP unit
	// is unchanged from release A.
	CPUnitSHA256:       "6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696",
	ControlPlaneSHA256: "beef175e029ecbe7be97f7c11f31acd123bb4e56e26bb6835e8717ea91790df2",
	VMCTLSHA256:        "f911414748768bd09ec32cb5eb40e68f57689e7a216358397081fb77934826b1",
	NodeAgentSHA256:    "c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f",
	FirecrackerSHA256:  "9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61",
	JailerSHA256:       "86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33",
	// = route-account's fragment_sha256 5be9bc98… (the same text as W2).
	FragmentSHA256: digest([]byte(fragmentText("M5", "ac-m5-forward"))),
	// The service-plan.json file hash (PLAN_SHA), not the inner plan_sha256
	// f1fa0103….
	ServicePlanPrefix:   "cfe6ff2e80adb6f462bf612faa67c3b2e5aa63d8c6fa6ad0a45906d6f2a1ddd0",
	AuthorizedKeyPrefix: "5ab055a0b10ac31fa856ce9f2ca3f302ed572044f91c43e7852924bbaf907519",
	ReceiptPrefixes: map[string]string{
		"data-fs":       "ab9579b284e6b81a277096094add976a4e86f540824846d5a103b861eb739d24",
		"route-account": "f17d2a7b59bbff3406d2ae4c7372ac583d4e5441f5f6538e66c8260faf56b34b",
		"cp-prepare":    "a41bac2bdf32497e288bfd73962d9faab75cee878454e71dc45718648fce6ac5",
		"cp-start":      "e6b82cba756594a0e1adf6eccae5a6d8a7cb1be54ddd01f23c787e2ee879e571",
		"node-prepare":  "cd753b51d42d9cbd2fa595cdb067df94361248c406e3b61830fcbef59e08f7fc",
	},
	// route-account: ssh_service_was active, reloaded.
	SSHActive:           true,
	RelayProjectPercent: 50,
	// The old releases 188b31a0/da882443 of 21 November are also still on
	// lab02 as evidence. This installation never used them, so it does not
	// bind them.
	Inputs: []string{
		LabRoot + "/release-m3-49a1a075-20261122",     // release A2 (REV_S2 49a1a075, W1′ C.2)
		LabRoot + "/release-m3-a10be53c-20261122",     // release B2 (REV_T2 a10be53c, W1′ C.2)
		DataRoot + "/linux-images/candidate-aXSTmFd4", // minimal candidate (W1, reused; data-fs source_candidate)
		LabRoot + "/release-v1.16.0-x86_64",           // Firecracker and jailer
	},
	// useradd --system gave 999/988 again (route-account f17d2a7b…); the CP
	// account 987/987 is read from the cp-prepare receipt at plan.
	Layout: m5Layout,
	M5: &M5Spec{
		// W3′ and W4 values are filled (the first part of the W6 r4 pin
		// PR). Only W5's counts are left.
		Pending: []PendingValue{
			{"M5.Transition", "W5 I-K", "observe-holds.sh / the CP rows after K.3: the expected success path is m5RerunSuccessTransition"},
		},
		ImageDir:     DataRoot + "/lab-m5-workspace-fs",
		Image:        DataRoot + "/lab-m5-workspace-fs/workspace.xfs",
		ImageBytes:   65536 << 20,
		LoopDevice:   "/dev/loop1",
		FSLabel:      "ac-m5-ws",
		SharedSource: "/dev/vdb",
		// data-fs: mount_id 62; image_filesystem /dev/vdb at DataRoot,
		// device 253:16, mount ID 46. These are the same numbers as W2's: M-A
		// detached the old loop device and unmounted the old lab XFS on this
		// boot, so the kernel gave them out again. The image is new (W2′'s
		// mkfs).
		LabMountID:    "62",
		DataMountID:   "46",
		DataDevice:    "253:16",
		CandidateName: "candidate-aXSTmFd4",
		RootSHA256:    "5b763472c8c33b758b2d78b9ae3589921b061b3d0d514c0e5c3117f86aee8521",
		DataSHA256:    "93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17",
		KernelSHA256:  "e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2",

		// HELPER_A2 (node-prepare node_agent_sha256) and HELPER_B2 (release
		// B2's node-agent, W1′; the REV_S2 audit, PR #562). H.2 installs B2,
		// and its receipt must name these two.
		HelperA: "c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f",
		HelperB: "cc3de14f254317a8b78717aef11a3df4afbcfd62d3bcf3d026113b152571582e",
		// W4 (23 November, DAY_T kept at 20261122, the day the window first
		// opened). H.1 hstage-dir printed the stage; hstage-seal printed
		// handoff_config_sha256 (CONFIG_SHA, = the sha256 of the 3110 B
		// handoff.json it printed) and the three target hashes (NODE_UNIT_B,
		// the helper unit, target/preflight.json). H.2 ran handoff-run.sh
		// WORK=handoff once. Its receipt runs/handoff/handoff.json was not
		// re-hashed on lab02: 2d238627… is the sha256 of the 6099 B the
		// payload printed with cat (handoff-run/output.txt, between
		// "== receipt handoff.json" and "receipt_stage="), whose last byte is
		// the file's own newline (the payload prints none between them, and
		// the tool writes json.dumps(indent=2) + "\n"). r4's plan reads the
		// file and refuses any other bytes. The receipt names HelperA as
		// installed_binary and HelperB as target_binary; its backups are the
		// installer's node unit ccb16955… (NODE_UNIT_A2, W3′ F.0), helper unit
		// 043595a3… and preflight.json 249d8f64…, which r4 binds to the
		// installer's complete.json, not to a pin here.
		HandoffStage:           LabRoot + "/m5-handoff-407fc408-20261122",
		HandoffWork:            "handoff",
		HandoffToolSHA256:      "407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff",
		HandoffConfigSHA256:    "f306d28b578e888745afc80cec54d0477ebc1b2cabfa6e446b07e792f01fe6f4",
		HandoffReceiptSHA256:   "2d238627659cabab01458df4e91c9ebc2c8872ce0f50284958b514ef11ef6e31",
		TargetNodeUnitSHA256:   "462f51641eb727e090415b2c41ad04cab32b119c560a07b1e39ad217ce141783",
		TargetHelperUnitSHA256: "ea600d3018e87b89fa003543b931e52beacb4d4679ff66bf9a3f444a7e03ad88",
		TargetPreflightSHA256:  "8b69db50121b2cc997318bf129dfbca996b5bd0e7d53482693b4e731c7547012",

		// W3′ F.0 (22 November, DAY_D 20261122) re-sealed the delivery stage
		// for release A2 (DT unchanged, G12 D6; node_unit_sha256 ccb16955…,
		// node_main_exe_sha256 = HelperA). Its runs/ holds F.4's retire and
		// F.5's dispose runs, each receipt stage=restored with the CLI's exit
		// 1 ("requested retirement/disposal is not pending": the node daemon
		// had executed each operation once first). m5CheckStage binds only
		// root protection and the inputs/ and runs/ location, so they are
		// accepted as they are (runbook "r4 and W6: the two restored runs need
		// no change").
		DeliveryStage:      LabRoot + "/m5-delivery-ec0c3532-20261122",
		DeliveryToolSHA256: "ec0c353235ebdd73622ef86751b37d267cc01f45b504bf30b7af290e8a66b814",
		FaultState:         LabRoot + "/m5-g4-fault",
		// W3′ F.2 fault-set (16:35:14Z) line 3: the source checkpoint of
		// machine 83ca84e4… and its fleet owner (the create operation). F.3
		// passed at the first attempt; fault-clear 16:36:26Z, fault-cleared
		// record=cleared. The resume cc7e8370…, retirement e1f688a6… and
		// disposal d659864b… are counted in Transition, not pinned here.
		FaultCheckpoint: "c7fdb7962ba19753bab256c40b70fb46",
		FaultOwner:      "ccd2c3b795065d4e6451f4b39a2eea8e",
		// M-A archived the first install's G4 records, and W3′ started
		// m5-g4-fault empty. F.3 did not miss the fault, so no record is
		// settled (the W3′ report: FaultSettled stays empty). A record r4 is
		// not told about refuses at plan.
		FaultSettled: nil,

		// Pending W5: the runbook's success path over this database
		// (m5RerunSuccessTransition). The r4 pin PR copies the observed
		// counts. If they differ, the difference is a finding to explain
		// before the pin, not a value to copy silently.
		Transition: m5RerunSuccessTransition,
	},
}

// InstallM520261127 is the W2″ reinstall (REV_S3 step 8: part D on 27
// November, re-run r3, from release A3 = REV_S3 3cadf7d1), bound by REV_S3
// step 9. Every value from D, and release A3/B3 from W1″, is the observed one
// (TestM5W2ppRecordedValues: the W2″ report's step-9 table, and its receipts
// and outputs). The W3″, W4″ and W5″ values are pending (M5Spec.Pending).
//
// Its Name, and so its anchors and its Stage, are new ("20261127"): M-A used
// the "20261120" ones and M-B the "20261122" ones, and both sets are still on
// lab02 (an anchor or a used stage is never reused). The G10 payloads still
// name M-B's stage, anchors and boot. The r4 pin PR after W5″ moves them to
// this installation's (runbook M.0, r4 pin PR checklist;
// TestM5PayloadsNameTheStageOnlyOncePinned).
var InstallM520261127 = &Installation{
	Name: "m5-20261127",
	// W2″ r3: every journalled command ran on 27 November, 16:10:05-16:13:17Z
	// (line 2 of each <install dir>/<command>/output.txt: the guest clock
	// install-tool.sh printed just before it ran the tool; node-prepare's
	// output ends 16:13:17). The preflight (16:06:03), plan-review and
	// apply-verify are read-only. As in W2 and W2′, no pinned payload printed
	// the journal hash. The line sequence, this window, the command starts
	// and the five full receipt hashes bind it, with JournalPrefix empty (M.0).
	Day:         "2026-11-27",
	JournalFrom: "16:10:00",
	JournalTo:   "16:14:00",
	CommandStarts: map[string]string{
		"data-fs":       "16:10:05",
		"route-account": "16:10:38",
		"cp-prepare":    "16:11:34",
		"cp-start":      "16:11:55",
		"node-prepare":  "16:13:15",
	},
	// The boot lab02 has run since its accepted reboot (the W1″ report; the
	// data-fs receipt names it). W2, M-A, W2′ and M-B ran on d7a1d856….
	BootID:         "462f4777-1321-45d4-9d3e-eb7388c580bf",
	ReservedNodeID: "0eabb6edc0672556cb4795cbfb0a2277",
	DatabaseName:   "ac_m5_4a3825f4b439",
	DatabaseRole:   "ac_m5_2cee2c8ed52e",
	Stage:          LabRoot + "/m5-teardown-20261127",
	// The G3 tool at its step-6b pin (TOOL_SHA, pins PR #776 at #623's merge
	// e18e4755), sealed by W2″'s install-seal. W2″ uploaded only the tool
	// and the key, so the test file is absent from ToolDir (its rule is
	// Optional) and stays at its pin.
	ToolDir:        LabRoot + "/m5-install-7a26d05b-20261127",
	ToolSHA256:     "7a26d05bacf4198ae56478d473865c87dde89ebe4bf5f5221bd5bc3c800a5562",
	ToolTestSHA256: "96092f6e35b80659520559084065582f6901e08552626695b8adedfde9af6ea2",
	// install-seal.sh makes every uploaded file root 0400. The key is W2″'s
	// new one (generated in r3).
	ToolKeyMode:   0o400,
	ToolKeySHA256: "631242036d62a8c1c1c934f51a1fef8bba7a4ed5dd103b2572dc6e44162b7966",
	TicketSource:  LabRoot + "/m5-install-7a26d05b-20261127/node.ticket",
	// Release A3 (REV_S3 3cadf7d1): cp-prepare and node-prepare. The CP unit
	// is unchanged from release A.
	CPUnitSHA256:       "6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696",
	ControlPlaneSHA256: "1df716aee489c20d9587e59c85d9e6f96cf174178c1974fbf8e6c6159c2d1e13",
	VMCTLSHA256:        "8a89e642212a34a53c2d17338e1f5e0c8a297a5eff9de67858ecac923d67b0b8",
	NodeAgentSHA256:    "6f5f440d0e42118dfc2aec1133aae92c6b4b8614ce205680cb56ffb7517abfa8",
	FirecrackerSHA256:  "9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61",
	JailerSHA256:       "86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33",
	// = route-account's fragment_sha256 5be9bc98… (the same text as W2, W2′).
	FragmentSHA256: digest([]byte(fragmentText("M5", "ac-m5-forward"))),
	// The service-plan.json file hash (PLAN_SHA), not the inner plan_sha256
	// b527d974….
	ServicePlanPrefix:   "155cf5404c73431322d5d327664437c6cfae35b1f30e8545eb29ff8674451994",
	AuthorizedKeyPrefix: "71fc0ae270387a8f4dc6654ba7f401e8fb65d215687f147f68e4cb015083c746",
	ReceiptPrefixes: map[string]string{
		"data-fs":       "cf9040509a8cdd9348b162f69fd94efb00db8dc87aa7b950b5eae6ec6c66a4a0",
		"route-account": "63adcb60a4d00d972ea1ba3e422867ca2d02ab5bae8f82563ce0275c0e3057e7",
		"cp-prepare":    "ab2836d1ba9b347294281e1ea4a2f5b11fa66b59cd3c7abbb8737ead39aa5411",
		"cp-start":      "78e8425e121f693a2cb80270952f388ee8e85dcb336308067cc33cf3b1a8dc56",
		"node-prepare":  "74f0242f1b29d7e4fe36229b1b387e141e7154cfbfacbfeb82d8eed7086d7adb",
	},
	// route-account 63adcb60…: ssh_service_was inactive, reloaded false,
	// run_sshd_created true (W2′ found it active and reloaded it). So the
	// journal has route-account's "directory /run/sshd" line and no reload,
	// and /run/sshd is left in place (r3's 18 November form).
	SSHActive:           false,
	RelayProjectPercent: 50,
	// The older releases of 21 and 22 November are also still on lab02 as
	// evidence. This installation never used them, so it does not bind them.
	Inputs: []string{
		LabRoot + "/release-m3-3cadf7d1-20261124",     // release A3 (REV_S3 3cadf7d1, W1″ C.2 r3)
		LabRoot + "/release-m3-a21b46a3-20261124",     // release B3 (REV_T3 a21b46a3, W1″ C.2 r3)
		DataRoot + "/linux-images/candidate-aXSTmFd4", // minimal candidate (W1, reused; data-fs source_candidate)
		LabRoot + "/release-v1.16.0-x86_64",           // Firecracker and jailer
	},
	// useradd --system gave 999/988 again (route-account 63adcb60…); the CP
	// account 987/987 is read from the cp-prepare receipt at plan.
	Layout: m5Layout,
	M5: &M5Spec{
		Pending: []PendingValue{
			{"M5.DeliveryStage", "W3″ F.0", "delivery-stage.sh WHAT=dir: /opt/agents-cloud-lab/m5-delivery-ec0c3532-<DAY_D″> (F.0 re-seals the stage with NODE_UNIT_A3; W3′'s 20261122 stage was archived by M-B)"},
			{"M5.FaultCheckpoint", "W3″ F.2", "fault-quota-set.sh MODE=apply line 3 checkpoint= of the F.3 proof's record"},
			{"M5.FaultOwner", "W3″ F.2", "fault-quota-set.sh MODE=apply line 3 owner= of the same record"},
			{"M5.HandoffStage", "W4″ H.1", "handoff-stage.sh WHAT=dir: /opt/agents-cloud-lab/m5-handoff-407fc408-<DAY_T of W4″>"},
			{"M5.HandoffWork", "W4″ H.2", "handoff-run.sh WORK= (the runbook's H.2 uses WORK=handoff)"},
			{"M5.HandoffConfigSHA256", "W4″ H.1", "handoff-stage.sh WHAT=seal handoff_config_sha256 (CONFIG_SHA)"},
			{"M5.HandoffReceiptSHA256", "W4″ H.2", "sha256 of runs/<WORK>/handoff.json (the handoff receipt, receipt_stage=completed)"},
			{"M5.TargetNodeUnitSHA256", "W4″ H.1", "handoff-stage.sh WHAT=seal target_node_unit_sha256 (NODE_UNIT_B)"},
			{"M5.TargetHelperUnitSHA256", "W4″ H.1", "handoff-stage.sh WHAT=seal target helper unit sha256"},
			{"M5.TargetPreflightSHA256", "W4″ H.1", "handoff-stage.sh WHAT=seal target_preflight sha256"},
			{"M5.Transition", "W5″ I-K", "observe-holds.sh / the CP rows after K.3: the expected success path is m5RerunSuccessTransition"},
		},
		ImageDir:     DataRoot + "/lab-m5-workspace-fs",
		Image:        DataRoot + "/lab-m5-workspace-fs/workspace.xfs",
		ImageBytes:   65536 << 20,
		LoopDevice:   "/dev/loop0",
		FSLabel:      "ac-m5-ws",
		SharedSource: "/dev/vdb",
		// data-fs cf904050…: loop_device /dev/loop0, mount_id 53;
		// image_filesystem /dev/vdb at DataRoot, device 253:16, mount ID 48.
		// The numbers are new: lab02 rebooted (462f4777…) after M-B, which had
		// removed W2′'s image. The image is new (W2″'s mkfs).
		LabMountID:    "53",
		DataMountID:   "48",
		DataDevice:    "253:16",
		CandidateName: "candidate-aXSTmFd4",
		RootSHA256:    "5b763472c8c33b758b2d78b9ae3589921b061b3d0d514c0e5c3117f86aee8521",
		DataSHA256:    "93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17",
		KernelSHA256:  "e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2",

		// HELPER_A3 (node-prepare node_agent_sha256) and HELPER_B3 (release
		// B3's node-agent, W1″; the REV_S3 audit A3.2). H.2 installs B3, and
		// its receipt must name these two.
		HelperA:                "6f5f440d0e42118dfc2aec1133aae92c6b4b8614ce205680cb56ffb7517abfa8",
		HelperB:                "6859487caeadd309ae51c188dafd530bf7173611079eb299fb7dd39252430c65",
		HandoffStage:           standInPath("W2″ handoff stage (W4″ day)", LabRoot+"/m5-handoff-407fc408-pending"),
		HandoffWork:            standInPath("W2″ handoff work", "pending-handoff-work"),
		HandoffToolSHA256:      "407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff",
		HandoffConfigSHA256:    standIn("W2″ handoff config", 0),
		HandoffReceiptSHA256:   standIn("W2″ handoff receipt", 0),
		TargetNodeUnitSHA256:   standIn("W2″ target node unit", 0),
		TargetHelperUnitSHA256: standIn("W2″ target helper unit", 0),
		TargetPreflightSHA256:  standIn("W2″ target preflight", 0),

		// W3″ F.0 seals a new delivery stage (DT unchanged).
		DeliveryStage:      standInPath("W2″ delivery stage (W3″ F.0 day)", LabRoot+"/m5-delivery-ec0c3532-pending"),
		DeliveryToolSHA256: "ec0c353235ebdd73622ef86751b37d267cc01f45b504bf30b7af290e8a66b814",
		FaultState:         LabRoot + "/m5-g4-fault",
		FaultCheckpoint:    standIn("W2″ checkpoint", 32),
		FaultOwner:         standIn("W2″ owner", 32),
		// M-B archived W3′'s G4 record, and W3″ starts m5-g4-fault empty. So
		// no record is settled unless W3″ settles a missed fault. Then the pin
		// PR appends it here (runbook M.0, checklist). A record r4 is not told
		// about refuses at plan.
		FaultSettled: nil,

		// Pending W5″: the runbook's success path over this fresh database
		// (m5RerunSuccessTransition, the same rows as W2′'s). The r4 pin PR
		// copies the observed counts. If they differ, the difference is a
		// finding to explain before the pin, not a value to copy silently.
		Transition: m5RerunSuccessTransition,
	},
}

// InstallM520261130 is the W2‴ reinstall (REV_S4 step 8: part D on 30
// November, from release A4 = REV_S4 1931f0d5), bound by REV_S4 step 9 as
// the success-path binding until REV_S5 step 9 moved CurrentM5 to the W2⁗
// install; it is now a record, like M-D's abandon binding of it. Every value from D, and release A4/B4 from W1‴,
// is the observed one (TestM5W2pppRecordedValues: the W2‴ report's step-9
// table, and its receipts and outputs). Its W3‴ and W4‴ values are filled
// from those windows' reports (the M-D PR, the r4 pin PR's first part); W5‴'s
// M5.Transition is pending for good: W5‴ stopped at I.5, and the install is
// torn down by the abandon mode w5ppp-i5 (InstallM5W5pppAbandon, runbook M-D).
//
// Its Name, and so its anchors and its Stage, are new ("20261130"): M-A used
// the "20261120" ones, M-B the "20261122" ones and M-C the "20261127" ones,
// and all three sets are still on lab02 (an anchor or a used stage is never
// reused). The G10 payloads still name M-C's stage, anchors and boot. The r4
// pin PR after W5‴ moves them to this installation's (runbook M.0, r4 pin PR
// checklist; TestM5PayloadsNameTheStageOnlyOncePinned).
var InstallM520261130 = &Installation{
	Name: "m5-20261130",
	// W2‴: every journalled command ran on 30 November, 15:37:04-15:39:02Z
	// (line 2 of each <install dir>/<command>/output.txt: the guest clock
	// install-tool.sh printed just before it ran the tool; node-prepare's
	// output ends 15:39:02). The preflight (15:36:14), plan-review and
	// apply-verify are read-only. As in W2-W2″, no pinned payload printed the
	// journal hash. The line sequence, this window (the W2‴ report's), the
	// command starts and the five full receipt hashes bind it, with
	// JournalPrefix empty (M.0).
	Day:         "2026-11-30",
	JournalFrom: "15:36:00",
	JournalTo:   "15:40:00",
	CommandStarts: map[string]string{
		"data-fs":       "15:37:04",
		"route-account": "15:37:20",
		"cp-prepare":    "15:37:54",
		"cp-start":      "15:38:07",
		"node-prepare":  "15:39:00",
	},
	// The boot lab02 has run since the second power loss, accepted for MC-R
	// and named by the W1‴ report (C.2) and the data-fs receipt. W2″ and M-C's
	// first attempts ran on 462f4777… and a185ab02….
	BootID:         "c1613882-bc6d-4db9-8b52-352ee9565fe3",
	ReservedNodeID: "e316599210fc843bb25cb386148ce1d0",
	DatabaseName:   "ac_m5_fb8193ae1888",
	DatabaseRole:   "ac_m5_0ddf865f654b",
	Stage:          LabRoot + "/m5-teardown-20261130",
	// The G3 tool at its REV_S4 step-6b pin (TOOL_SHA, pins PR at #799's
	// merge 254175f3), sealed by W2‴'s install-seal. W2‴ uploaded only the
	// tool and the key, so the test file is absent from ToolDir (its rule is
	// Optional) and stays at its pin.
	ToolDir:        LabRoot + "/m5-install-784d3044-20261130",
	ToolSHA256:     "784d3044b9a551eece1a834a743ce9205ec27f962e274712be11d08b5b5669ca",
	ToolTestSHA256: "dfa26a4298da6c75727bbea649f331475abb7d37c7be0870ed8d9853a6cfd010",
	// install-seal.sh makes every uploaded file root 0400. The key is W2‴'s
	// new one.
	ToolKeyMode:   0o400,
	ToolKeySHA256: "aa259aac0fb09ff68ce4e48bafdc961c881933fc2706c7cd40140e16654c4d8b",
	TicketSource:  LabRoot + "/m5-install-784d3044-20261130/node.ticket",
	// Release A4 (REV_S4 1931f0d5): cp-prepare and node-prepare. The CP unit
	// is unchanged from release A.
	CPUnitSHA256:       "6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696",
	ControlPlaneSHA256: "12c01bac218033515f555b5d279c54b62c41b8672bba163bbc67f68b67219256",
	VMCTLSHA256:        "c511f9dc33d1da006ee65bef181e883821d18bb82c97608c749a5df9c7a17551",
	NodeAgentSHA256:    "e126d95ea07d78147ed6d1f347b725a03aa1a0a4be8fea1dc24082a5c86b0c11",
	FirecrackerSHA256:  "9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61",
	JailerSHA256:       "86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33",
	// = route-account's fragment_sha256 5be9bc98… (the same text as W2-W2″).
	FragmentSHA256: digest([]byte(fragmentText("M5", "ac-m5-forward"))),
	// The service-plan.json file hash (PLAN_SHA), not the inner plan_sha256
	// b4c14a20….
	ServicePlanPrefix:   "79d89cff1e01a2b7668f076515bbd98c8f1b0ff7b07883f6c3519822b401cd42",
	AuthorizedKeyPrefix: "5a72346291280f4d9362675364ceadcea999707770c6fb33e3ede10d6c8ca7e5",
	ReceiptPrefixes: map[string]string{
		"data-fs":       "2a1f06245fd60a43ea2fc9f91c2c77508982c1838b591b89ccb451551e4d2ff0",
		"route-account": "4782974f59fc697a56872f78c85b9b205d5c11e448693c68ed8f387b98a05702",
		"cp-prepare":    "969a709ae46ef44a00a3611e96b164d4d29c51cd598675801d69faef7cb00e6c",
		"cp-start":      "f5682b260170264062be4adce986fc085fe410ad4a665658a80cc7fb43e31a81",
		"node-prepare":  "d5a90374630f46a2b39a9543af65b04b963c2207f8036b1c441efa961a10f531",
	},
	// route-account 4782974f…: ssh_service_was inactive, reloaded
	// false, run_sshd_created false. ssh.service was inactive as at W2″, but
	// /run/sshd was already there: MC-R r4's plan had made it on this boot and
	// left it in place. So the journal has neither route-account's
	// "directory /run/sshd" line nor a reload (RunSSHDFound), and /run/sshd
	// is left in place.
	SSHActive:           false,
	RunSSHDFound:        true,
	RelayProjectPercent: 50,
	// The older releases of 21, 22 and 24 November are also still on lab02
	// as evidence. This installation never used them, so it does not bind
	// them.
	Inputs: []string{
		LabRoot + "/release-m3-1931f0d5-20261127",     // release A4 (REV_S4 1931f0d5, W1‴ C.2)
		LabRoot + "/release-m3-98d28e2b-20261127",     // release B4 (REV_T4 98d28e2b, W1‴ C.2)
		DataRoot + "/linux-images/candidate-aXSTmFd4", // minimal candidate (W1, reused; data-fs source_candidate)
		LabRoot + "/release-v1.16.0-x86_64",           // Firecracker and jailer
	},
	// useradd --system gave 999/988 again (route-account 4782974f…);
	// the CP account 987/987 is read from the cp-prepare receipt at plan.
	Layout: m5Layout,
	M5: &M5Spec{
		// The W3‴ and W4‴ values are filled (the first part of the r4 pin PR,
		// made by the M-D PR as M-B's PR made it for the W2′ install; runbook
		// M-D): only W5‴'s M5.Transition is pending, and W5‴ stopped at I.5,
		// so it stays pending for good. The install is torn down by the abandon
		// mode w5ppp-i5 (InstallM5W5pppAbandon).
		Pending: []PendingValue{
			{"M5.Transition", "W5‴ I-K", "observe-holds.sh / the CP rows after K.3: the expected success path is m5RerunSuccessTransition"},
		},
		ImageDir:     DataRoot + "/lab-m5-workspace-fs",
		Image:        DataRoot + "/lab-m5-workspace-fs/workspace.xfs",
		ImageBytes:   65536 << 20,
		LoopDevice:   "/dev/loop0",
		FSLabel:      "ac-m5-ws",
		SharedSource: "/dev/vdb",
		// data-fs 2a1f0624…: loop_device /dev/loop0, mount_id 52;
		// image_filesystem /dev/vdb at DataRoot, device 253:16, mount ID
		// 48. The image is new (W2‴'s mkfs; MC-R r4 removed W2″'s).
		LabMountID:    "52",
		DataMountID:   "48",
		DataDevice:    "253:16",
		CandidateName: "candidate-aXSTmFd4",
		RootSHA256:    "5b763472c8c33b758b2d78b9ae3589921b061b3d0d514c0e5c3117f86aee8521",
		DataSHA256:    "93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17",
		KernelSHA256:  "e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2",

		// HELPER_A4 (node-prepare node_agent_sha256) and HELPER_B4 (release
		// B4's node-agent, W1‴; the REV_S4 audit A4.2). H.2 installs B4, and
		// its receipt must name these two.
		HelperA: "e126d95ea07d78147ed6d1f347b725a03aa1a0a4be8fea1dc24082a5c86b0c11",
		HelperB: "189d711039c541ff638be63161423bca9db87fbfbd2a5a637a9762842b49058f",
		// W4‴ (docs/reports/m5-lab02-w4ppp-2026-11-30.md, "The W4‴ values
		// for the W6 r4 pin PR"): hstage-dir, hstage-seal, handoff-run
		// WORK=handoff, and the receipt runs/handoff/handoff.json (6,096 B,
		// receipt_stage=completed) hashed from the payload's verbatim cat.
		HandoffStage:           LabRoot + "/m5-handoff-407fc408-20261130",
		HandoffWork:            "handoff",
		HandoffToolSHA256:      "407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff",
		HandoffConfigSHA256:    "f65bcfb58cdb116e5dfda3ec1547114b55fd408ecb89259079b83436d71126cd",
		HandoffReceiptSHA256:   "a84ce7c6f99e03e233cc9806940151c59ac1015e8b0fd3a4065361ef62e265fd",
		TargetNodeUnitSHA256:   "2eb6fa9552eae1c3886247798a10e3497c578cfc036f5b410f2f6001c9640446",
		TargetHelperUnitSHA256: "352d6081c009c45ff9fa5b49f5497a6229c8716c4d85c2d40ec2fb394ce67101",
		TargetPreflightSHA256:  "7a7c786f91da1bc84fa7f58baf2afe6f3a80e59f05411071348fd858223b723c",

		// W3‴ (docs/reports/m5-lab02-w3ppp-2026-11-30.md): F.0's dstage-dir
		// (DAY_D‴ = 20261130), and line 3 of F.2's fault-set (16:09:13Z,
		// "mode=apply checkpoint=85953374… owner=4e17ad4d…"); fault-cleared
		// printed record=cleared. F.3 did not miss the fault.
		DeliveryStage:      LabRoot + "/m5-delivery-ec0c3532-20261130",
		DeliveryToolSHA256: "ec0c353235ebdd73622ef86751b37d267cc01f45b504bf30b7af290e8a66b814",
		FaultState:         LabRoot + "/m5-g4-fault",
		FaultCheckpoint:    "85953374cbc838f3298516bfaba61ff1",
		FaultOwner:         "4e17ad4dd623897b8245f42335ccc7c9",
		// W3″ stopped at E.4, before F.2, so it made no G4 record, and W3‴
		// starts m5-g4-fault empty. So no record is settled unless W3‴
		// settles a missed fault. Then the pin PR appends it here (runbook
		// M.0, checklist). A record r4 is not told about refuses at plan.
		FaultSettled: nil,

		// Pending W5‴: the runbook's success path over this fresh database
		// (m5RerunSuccessTransition, the same rows as W2′'s and W2″'s). The r4
		// pin PR copies the observed counts. If they differ, the difference is
		// a finding to explain before the pin, not a value to copy silently.
		Transition: m5RerunSuccessTransition,
	},
}

// InstallM520261204 is the W2⁗ reinstall (REV_S5 step 8: part D on 4
// December, from release A5 = REV_S5 209328d6), bound by REV_S5 step 9 as
// the success-path binding. Every value from D, and release A5/B5 from W1⁗,
// is the observed one (TestM5W2ppppRecordedValues: the W2⁗ report's step-9
// table, and its receipts and outputs). The W6 r4 pin PR (REV_S5 step 13)
// filled the W3⁗, W4⁗ and W5⁗ values from the raw evidence
// (TestM5W3ppppW5ppppRecordedValues: the W3⁗, W4⁗ and W5⁗ reports), so
// M5Spec.Pending is empty.
//
// Its Name, and so its anchors and its Stage, are new ("20261204"): M-A used
// the "20261120" ones, M-B the "20261122" ones, M-C the "20261127" ones and
// M-D the "20261130" ones, and all four sets are still on lab02 (an anchor or
// a used stage is never reused). The r4 pin PR moved the G10 payloads to this
// installation's stage, anchors and boot (runbook M.0, r4 pin PR checklist
// item 7; TestM5PayloadsNameTheStageOnlyOncePinned).
//
// Its helper (HELPER_A5, and HELPER_B5 after the handoff) keeps the CKP-12
// guest console tail, so r4 archives and removes /var/lib/agents-cloud-helper
// (M5Spec.ConsoleTail; runbook N1, m5_console.go).
var InstallM520261204 = &Installation{
	Name: "m5-20261204",
	// W2⁗: every journalled command ran on 4 December, 10:58:39-11:00:33Z
	// (line 2 of each <install dir>/<command>/output.txt: the guest clock
	// install-tool.sh printed just before it ran the tool; node-prepare's
	// output ends 11:00:33). The preflight (10:58:28), plan-review and
	// apply-verify are read-only. As in W2-W2‴, no pinned payload printed the
	// journal hash. The line sequence, this window (the W2⁗ report's), the
	// command starts and the five full receipt hashes bind it, with
	// JournalPrefix empty (M.0).
	Day:         "2026-12-04",
	JournalFrom: "10:58:00",
	JournalTo:   "11:01:00",
	CommandStarts: map[string]string{
		"data-fs":       "10:58:39",
		"route-account": "10:58:55",
		"cp-prepare":    "10:59:30",
		"cp-start":      "10:59:41",
		"node-prepare":  "11:00:31",
	},
	// The boot lab02 has run since the lab host reboots of 3 December,
	// accepted in writing by the coordinator and named by the W1⁗ report
	// (C.2) and the data-fs receipt. W2‴ and M-D ran on c1613882….
	BootID:         "629495c4-9033-4325-9a62-40d07e9e9bba",
	ReservedNodeID: "4ba417f76dbd9104c07deb8793d80490",
	DatabaseName:   "ac_m5_7b62d52aa70b",
	DatabaseRole:   "ac_m5_8911b51ed52a",
	Stage:          LabRoot + "/m5-teardown-20261204",
	// The G3 tool at its REV_S5 step-6b pin (TOOL_SHA, pins PR #912 at #909's
	// merge 160d0404), sealed by W2⁗'s install-seal. W2⁗ uploaded only the
	// tool and the key, so the test file is absent from ToolDir (its rule is
	// Optional) and stays at its pin.
	ToolDir:        LabRoot + "/m5-install-bcc52486-20261204",
	ToolSHA256:     "bcc52486d0fa7ba18a6b620abfaa9adee539b753e4931f0b00df1a3fb132269e",
	ToolTestSHA256: "c93e8daf29af6dbb8c65fb9f9b37f1fb2a1d89dc8667b363aacc638c6b59c184",
	// install-seal.sh makes every uploaded file root 0400. The key is W2⁗'s
	// new one.
	ToolKeyMode:   0o400,
	ToolKeySHA256: "81654dfadcf577e37c60f36e6a550bc176ae3f75f30183fefef27385fcbb5619",
	TicketSource:  LabRoot + "/m5-install-bcc52486-20261204/node.ticket",
	// Release A5 (REV_S5 209328d6): cp-prepare and node-prepare. The CP unit
	// is unchanged from release A.
	CPUnitSHA256:       "6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696",
	ControlPlaneSHA256: "d376d41eefbde1c30b9e1c11f919f01223e506c25e1dbdf311826bde5851214e",
	VMCTLSHA256:        "3ffc35b3be2330ce44114ca032e879fbf8787db7ef94f49cbc15c38bcfc210de",
	NodeAgentSHA256:    "855d0e2e5d84e1188b3a90e45e55c8c40bfb4997c7a8fc9ff6a389082f69aa17",
	FirecrackerSHA256:  "9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61",
	JailerSHA256:       "86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33",
	// = route-account's fragment_sha256 5be9bc98… (the same text as W2-W2‴).
	FragmentSHA256: digest([]byte(fragmentText("M5", "ac-m5-forward"))),
	// The service-plan.json file hash (PLAN_SHA), not the inner plan_sha256
	// 285be0f4….
	ServicePlanPrefix:   "a383aa6753cff230962cba4f8b7bf93eb3262c93dbdf4a5b00fd8c0c5a370fc6",
	AuthorizedKeyPrefix: "791a0d82a586df5e32afd3f02e79dfbca207f4382bcfffb30b07ad8664a70860",
	ReceiptPrefixes: map[string]string{
		"data-fs":       "dcc4930e281430a9f3fa88c1672b30e57199e2e781e153a885159ef2e9ed77a1",
		"route-account": "bb6e77b84bb637e7a541097fe90c8de3c6fdeca38e25b8931e1f8267c8e55e74",
		"cp-prepare":    "02d6e92825082767f16d9e9324e9c63c7e3080e97fc962dfb4ddf4ca39c72dcd",
		"cp-start":      "5114acc22a50dcc202752b0fed018a7bf302be615dc69f049599ff30ae95c400",
		"node-prepare":  "ec1d957513a8bb8e68336e0b3fcf4e9a5bde1e4acf278441aed2f5cf809c5b26",
	},
	// route-account bb6e77b8…: ssh_service_was inactive, reloaded false,
	// run_sshd_created true. On this boot /run/sshd was absent, so the tool
	// created and journalled it: r4's inactive shape (W2″'s, not W2‴'s
	// found-/run/sshd one), and /run/sshd is left in place.
	SSHActive:           false,
	RunSSHDFound:        false,
	RelayProjectPercent: 50,
	// The older releases of 21, 22, 24 and 27 November are also still on
	// lab02 as evidence. This installation never used them, so it does not
	// bind them.
	Inputs: []string{
		LabRoot + "/release-m3-209328d6-20261204",     // release A5 (REV_S5 209328d6, W1⁗ C.2)
		LabRoot + "/release-m3-5047af9b-20261204",     // release B5 (REV_T5 5047af9b, W1⁗ C.2)
		DataRoot + "/linux-images/candidate-aXSTmFd4", // minimal candidate (W1, reused; data-fs source_candidate)
		LabRoot + "/release-v1.16.0-x86_64",           // Firecracker and jailer
	},
	// useradd --system gave 999/988 again (route-account bb6e77b8…);
	// the CP account 987/987 is read from the cp-prepare receipt at plan.
	Layout: m5Layout,
	M5: &M5Spec{
		// Every W3⁗, W4⁗ and W5⁗ value is filled (the W6 r4 pin PR, REV_S5
		// step 13): nothing is pending.
		Pending:      nil,
		ImageDir:     DataRoot + "/lab-m5-workspace-fs",
		Image:        DataRoot + "/lab-m5-workspace-fs/workspace.xfs",
		ImageBytes:   65536 << 20,
		LoopDevice:   "/dev/loop0",
		FSLabel:      "ac-m5-ws",
		SharedSource: "/dev/vdb",
		// data-fs dcc4930e…: loop_device /dev/loop0, mount_id 56;
		// image_filesystem /dev/vdb at DataRoot, device 253:16, mount ID
		// 48. The image is new (W2⁗'s mkfs; M-D.6 removed W2‴'s).
		LabMountID:    "56",
		DataMountID:   "48",
		DataDevice:    "253:16",
		CandidateName: "candidate-aXSTmFd4",
		RootSHA256:    "5b763472c8c33b758b2d78b9ae3589921b061b3d0d514c0e5c3117f86aee8521",
		DataSHA256:    "93016547743b9765a209c4634e29a80074b6d842d4a900d41fe0599d337aef17",
		KernelSHA256:  "e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2",

		// HELPER_A5 (node-prepare node_agent_sha256) and HELPER_B5 (release
		// B5's node-agent, W1⁗; the REV_S5 audit A5.2). H.2 installs B5, and
		// its receipt must name these two.
		HelperA: "855d0e2e5d84e1188b3a90e45e55c8c40bfb4997c7a8fc9ff6a389082f69aa17",
		HelperB: "e6b0e4ef14ba6e4082890534ae669240ceadbf245cc1709bb209f579ff20ab61",
		// W4⁗ (4 December, DAY_T 20261204 = release B5's day). H.1
		// hstage-dir printed the stage; hstage-seal printed the two target
		// unit hashes and handoff.json (3110 B), whose sha256 is
		// handoff_config_sha256 (CONFIG_SHA); target_preflight is that
		// file's entry. H.2 ran handoff-run.sh WORK=handoff once
		// (tool_exit=0, receipt_stage=completed). Its receipt
		// runs/handoff/handoff.json was not re-hashed on lab02: d6c133bb… is
		// the sha256 of the 6090 B the payload printed with cat
		// (handoff-run/output.txt, between "== receipt handoff.json" and
		// "receipt_stage="), whose last byte is the file's own newline (the
		// tool writes json.dumps(indent=2) + "\n", and re-serialising the
		// printed bytes gives them back exactly). r4's plan reads the file
		// and refuses any other bytes. The receipt's config names HelperA
		// as installed_binary and HelperB as target_binary; its sources are
		// the installer's node unit ec06162c… (NODE_UNIT_A5, W3⁗ F.0),
		// helper unit abb8ec17… and preflight.json aae9fab8…, which r4 binds
		// to the installer's complete.json, not to a pin here.
		HandoffStage:           LabRoot + "/m5-handoff-407fc408-20261204",
		HandoffWork:            "handoff",
		HandoffToolSHA256:      "407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff",
		HandoffConfigSHA256:    "19318eb4e00a769043fb72d051fc229b562c1cce21bdf706fc3907e62d9a5bd4",
		HandoffReceiptSHA256:   "d6c133bb19c27748607c668c7d5a0444aa18bab80ac4ad2ecea02490d5102aa2",
		TargetNodeUnitSHA256:   "85bd85a15b25029974eee13df8667e77076adc64d29cf692fb1dac4cd0ccca31",
		TargetHelperUnitSHA256: "d51570e8041a5ed3a6027279f5651531c29ee5207867c1b606df964e3be57d30",
		TargetPreflightSHA256:  "32d1d5610f773838cc563fca00efac834ca14386bedcff95682f433ea15a42e9",

		// W3⁗ F.0 (4 December, DAY_D⁗ 20261204) re-sealed the delivery
		// stage for release A5 (DT unchanged; node_unit_sha256 ec06162c…,
		// NODE_UNIT_A5; node_main_exe_sha256 = HelperA). Its runs/ holds
		// F.4's retire and F.5's dispose runs (W3′'s form: receipt
		// stage=restored, CLI exit 1) and W5⁗'s evidence-r1, accept-r1,
		// launch-r1, collect and cleanup runs with inputs/selectors-r1.json.
		// m5CheckStage binds only root protection and the inputs/ and runs/
		// location, so they are accepted as they are.
		DeliveryStage:      LabRoot + "/m5-delivery-ec0c3532-20261204",
		DeliveryToolSHA256: "ec0c353235ebdd73622ef86751b37d267cc01f45b504bf30b7af290e8a66b814",
		FaultState:         LabRoot + "/m5-g4-fault",
		// W3⁗ F.2 fault-set (12:42:58Z) line 3: the source checkpoint of
		// machine 3d445914… and its fleet owner (the create operation,
		// SOURCE_OP). F.3 passed at the first attempt; fault-clear
		// 12:43:53Z, fault-cleared record=cleared. The resume 5112fca0…,
		// retirement 5443589e… and disposal 8994c5f9… are counted in
		// Transition, not pinned here.
		FaultCheckpoint: "86fe833ff113e1b14218083851ad8959",
		FaultOwner:      "1fa77f996d48bd20b243694bc062a517",
		// M-D archived W3‴'s cleared record with the m5-g4-fault stage, so
		// W3⁗ started m5-g4-fault empty. F.3 did not miss the fault, so no
		// record is settled (FaultSettled stays empty). A record r4 is not
		// told about refuses at plan.
		FaultSettled: nil,

		// W5⁗ (the retry, 4 December): holds-close (= holds-k3) read exactly
		// the runbook's success path over this fresh database
		// (m5RerunSuccessTransition, the same rows as W2′'s, W2″'s and
		// W2‴'s): checkpoints 86fe833f… and 56b71e55…, both retired; resume
		// attempts 5112fca0… (F.3), b01ab9ee… (I.4) and eaf6b211… (K.1); the
		// retirement 5443589e… and the disposal 8994c5f9…, complete; the
		// transition attempt b01ab9ee…, completed; the preparation
		// 3fe1546c…; collection b3288383… and cleanup 1b58b3c2…, complete; no
		// cancellation, no owner observation; no open hold. The observed
		// counts equal it, so it is kept (checklist item 3).
		Transition: m5RerunSuccessTransition,

		// The REV_S5 helper's guest console tail (runbook N1).
		ConsoleTail: true,

		// W6 stopped at M.3 (#935): the transition-cleaned drain verifier
		// refused the published typed pin (#937). Release A5's vmctl has
		// the same verifier in network-recover, so the resumed W6 runs
		// step 03 with the vmctl built from r4's merge, staged beside r4
		// (runbook "W6 resume after the M.3 drain refusal").
		StagedVMCTL: true,
	},
}

// CurrentM5 is the installation the r4 command (cmd/lab-m5-teardown) binds:
// the W2⁗ reinstall (REV_S5 step 9), its success-path binding. The W2‴
// reinstall InstallM520261130 is a record, torn down by M-D through
// InstallM5W5pppAbandon (CurrentM5Abandon); the W2″ reinstall
// InstallM520261127 (M-C) and the W2′ reinstall InstallM520261122 (M-B) are
// records too.
var CurrentM5 = InstallM520261204

// m5 returns the selected M5 spec, or nil for an M3 installation.
func m5() *M5Spec {
	if selected == nil {
		return nil
	}
	return selected.M5
}

// labMount is the lab filesystem's mount point, the installer data_dir.
func labMount() string { return RuntimeRoot }

// labDataAnchor is where the lab filesystem's contents are copied.
func labDataAnchor() string { return Anchors[3] }

func labArchiveTarget() string  { return labDataAnchor() + "/" + labFSDir }
func labArchivePartial() string { return labDataAnchor() + "/" + labFSPartial }

// labCandidateDir is the candidate image directory data-fs wrote on the lab
// filesystem (relative to the mount).
func labCandidateRel() string { return "linux-images/" + m5().CandidateName }

// helperBExe is the handoff's target release path.
func helperBExe() string { return ReleaseRoot + "/releases/" + m5().HelperB + "/node-agent" }

// helperAExe is the installer's release path.
func helperAExe() string { return ReleaseRoot + "/releases/" + m5().HelperA + "/node-agent" }

// m5Inputs are the four input directories, by role.
func m5ReleaseA() string       { return selected.Inputs[0] }
func m5ReleaseB() string       { return selected.Inputs[1] }
func m5Candidate() string      { return selected.Inputs[2] }
func m5Firecracker() string    { return selected.Inputs[3] }
func m5StageName(i int) string { return []string{"delivery-stage", "handoff-stage", "g4-fault"}[i] }

// m5StageRoles are the indices (m5StageName) of the lab work directories the
// installation has: all three, or without the handoff stage when abandoning
// an installation the handoff never reached (W3c).
func m5StageRoles() []int {
	if a := m5Abandon(); a != nil && !a.stagesRan() {
		// W3″ stopped at E.4: no delivery stage, no G4 record, no handoff.
		return []int{}
	}
	if !m5HandoffRan() {
		return []int{0, 2}
	}
	return []int{0, 1, 2}
}

func m5StageSource(i int) string {
	return []string{m5().DeliveryStage, m5().HandoffStage, m5().FaultState}[i]
}

func m5LabStages() []string {
	var out []string
	for _, i := range m5StageRoles() {
		out = append(out, m5StageSource(i))
	}
	return out
}

// discardSysfs is the loop device's discard knob that data-fs journalled.
func discardSysfs() string {
	return "/sys/block/" + filepath.Base(m5().LoopDevice) + "/queue/discard_max_bytes"
}

// m5Describe is the M5 part of PrintAllowlist.
func m5Describe() []string {
	s := m5()
	out := []string{
		fmt.Sprintf("binding: lab filesystem image %s (%d bytes, fully allocated) on %s (data XFS mount %s, device %s), loop %s, label %s, mounted rw,prjquota at %s as mount %s (data-fs receipt; same boot only)", s.Image, s.ImageBytes, s.SharedSource, s.DataMountID, s.DataDevice, s.LoopDevice, s.FSLabel, labMount(), s.LabMountID),
		m5HandoffDescription(s),
		fmt.Sprintf("binding: transition lifecycle %+v; G4 fault %s/%s cleared (settled earlier records %v, cleared), project %d absent", s.Transition, s.FaultState, s.FaultCheckpoint, faultSettledNames(s), G4Project),
	}
	if faultRecordPath(s) == "" {
		out[2] = fmt.Sprintf("binding: transition lifecycle %+v; no G4 fault record, delivery or handoff stage (none may exist under %s), project %d absent", s.Transition, LabRoot, G4Project)
	}
	if l := liveVMMDescription(); l != "" {
		out = append(out, l)
	}
	if l := stagedDescription(); l != "" {
		out = append(out, l)
	}
	if l := deadNodeDescription(); l != "" {
		out = append(out, l)
	}
	if l := consoleTailDescription(); l != "" {
		out = append(out, l)
	}
	if l := coldDescription(); l != "" && coldLoss() {
		out[0] = fmt.Sprintf("binding: lab filesystem image %s (%d bytes) on %s, label %s; the data-fs receipt's loop %s, mount %s and data XFS mount %s were of boot %s: after the reset the accept-loss route removes the image unattached (below), on this boot's data XFS mount of %s", s.Image, s.ImageBytes, s.SharedSource, s.FSLabel, s.LoopDevice, s.LabMountID, s.DataMountID, BootID, s.SharedSource)
		out = append(out, l)
	} else if l != "" {
		out[0] = fmt.Sprintf("binding: lab filesystem image %s (%d bytes) on %s, label %s; the data-fs receipt's loop %s, mount %s and data XFS mount %s were of boot %s: after the reset plan attaches the image read-only itself (below), on this boot's data XFS mount of %s", s.Image, s.ImageBytes, s.SharedSource, s.FSLabel, s.LoopDevice, s.LabMountID, s.DataMountID, BootID, s.SharedSource)
		out = append(out, l)
	}
	return out
}

// pendingFields lists the pending fields in spec order.
func pendingFields(s *M5Spec) string {
	out := make([]string, 0, len(s.Pending))
	for _, p := range s.Pending {
		out = append(out, p.Field)
	}
	return strings.Join(out, ", ")
}

// m5Unpinned refuses an M5 installation a later window still has to fill:
// any M5Spec.Pending entry, and independently any value that is still a
// stand-in (standIn, standInPath), so that emptying Pending without filling
// its values refuses too (the tests that bind the two are not run by any
// gate before M.1 builds the binary). Plan and Apply call it first. The
// transition counts are a struct, not a stand-in string: left at
// m5SuccessTransition with Pending emptied, they still have to equal the live
// database exactly at plan, which fails closed.
func m5Unpinned() error {
	s := m5()
	if s == nil {
		return nil
	}
	if len(s.Pending) != 0 {
		return fmt.Errorf("refusing: %d M5 installation values are still pending (%s); the r4 pin PR must fill them from the W3c-W5 evidence before r4 can plan (runbook M.0, r4 pin PR checklist)", len(s.Pending), pendingFields(s))
	}
	if left := standInFields(selected); len(left) != 0 {
		return fmt.Errorf("refusing: M5 installation values %s still hold stand-ins although none is listed pending; the r4 pin PR must fill them (runbook M.0, r4 pin PR checklist)", strings.Join(left, ", "))
	}
	return nil
}

// standInFields lists, sorted, the Go paths of the installation's strings
// that are still stand-ins (M5.Pending's own strings excluded).
func standInFields(in *Installation) []string {
	values := map[string]string{}
	m5StringValues("", reflect.ValueOf(in).Elem(), values)
	var out []string
	for path, v := range values {
		if path == "M5.Pending" || strings.HasPrefix(path, "M5.Pending[") {
			continue
		}
		if _, ok := standIns[v]; ok {
			out = append(out, path)
		}
	}
	sort.Strings(out)
	return out
}

// m5StringValues walks v and returns every string it holds by Go path
// ("M5.FaultCheckpoint", "ReceiptPrefixes[data-fs]", "Inputs[0]").
func m5StringValues(path string, v reflect.Value, out map[string]string) {
	switch v.Kind() {
	case reflect.Pointer:
		if !v.IsNil() {
			m5StringValues(path, v.Elem(), out)
		}
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			p := v.Type().Field(i).Name
			if path != "" {
				p = path + "." + p
			}
			m5StringValues(p, v.Field(i), out)
		}
	case reflect.Map:
		for _, k := range v.MapKeys() {
			m5StringValues(fmt.Sprintf("%s[%v]", path, k), v.MapIndex(k), out)
		}
	case reflect.Slice:
		for i := 0; i < v.Len(); i++ {
			m5StringValues(fmt.Sprintf("%s[%d]", path, i), v.Index(i), out)
		}
	case reflect.String:
		out[path] = v.String()
	}
}

func m5HandoffDescription(s *M5Spec) string {
	handoff := fmt.Sprintf("helper handoff %s run %s (tool %s, config %s, receipt %s): node and helper units and preflight.json only as its target bytes over the installer's bytes; release %s (0555) beside %s", s.HandoffStage, s.HandoffWork, s.HandoffToolSHA256, s.HandoffConfigSHA256, s.HandoffReceiptSHA256, filepath.Dir(helperBExe()), filepath.Dir(helperAExe()))
	if a := s.Abandon; a != nil && a.Kind == AbandonTransitioning && a.Launch != nil {
		return transitioningDescription(s)
	}
	if a := s.Abandon; a != nil && a.handoffRan() {
		var runs []string
		for _, r := range a.Delivery.Runs {
			runs = append(runs, r.Name)
		}
		var policies []string
		for _, p := range a.Policies {
			policies = append(policies, p.ID)
		}
		return fmt.Sprintf("binding: ABANDON %s: %s; targets node unit %s, helper unit %s, preflight.json %s over backups %v; open rows exactly machine %s suspended/suspended gen %d on %s (reservation %d vCPU/%d MiB compute released, %d MiB disk held), checkpoint %s resume_retryable (suspend %s, reservation %d MiB), resume %s retired (%s, command %s) and disposed (%s, command %s, %d MiB), one execution each, no incomplete retirement; transition policies %v expired, unrevoked, never prepared; helper owner %s ownership %s manifest %s, the resume's records exactly %v; delivery stage exactly runs %v and inputs; drain without %v, moved by rename to %s/%s before 03; special files only the idle stopped-jail set below %s (bound, not copied); the owner's guest images verified in place, not copied",
			a.Name, handoff, s.TargetNodeUnitSHA256, s.TargetHelperUnitSHA256, s.TargetPreflightSHA256, a.HandoffBackups, a.Machine, a.MachineGeneration, a.ResumeOp, a.VCPUs, a.MemoryMiB, a.MachineDiskMiB, a.Checkpoint, a.SuspendOp, a.CheckpointMiB, a.ResumeOp, a.Retirement, a.RetirementCommandSHA, a.Disposal, a.DisposalCommandSHA, a.DisposalCopyMiB,
			policies, a.Owner, a.OwnershipFileSHA256, a.ManifestSHA256, a.ResumeRecords, runs, abandonSkip(a), labMount(), a.Quarantine, abandonJail(workspaceRel+"/fleet", a))
	}
	if a := s.Abandon; a != nil && a.Kind == AbandonSuspending && a.Cold != nil && a.Cold.AcceptLoss {
		return fmt.Sprintf("binding: ABANDON %s: no handoff (release %s alone, every installed file at the bytes the reviewed service plan fixes: the installer's completion receipt is in the lab image); open rows exactly machine %s suspended/running gen %d on its create operation %s (reservation %d vCPU/%d MiB/%d MiB, nothing released), checkpoint %s suspending (suspend %s, no receipt, reservation %d MiB), no attempt, retirement, disposal or policy; the helper owner %s, its retained intent, capture and dead jail are inside the lab image, which is removed unread (accept-loss route): no owner, intent, special file or guest image is checked, archived or verified in place",
			a.Name, filepath.Dir(helperAExe()), a.Machine, a.MachineGeneration, a.Owner, a.VCPUs, a.MemoryMiB, a.MachineDiskMiB, a.Checkpoint, a.SuspendOp, a.CheckpointMiB, a.Owner)
	}
	if a := s.Abandon; a != nil && a.Kind == AbandonSuspending && a.Cold != nil {
		uid, gid, _ := a.jailIDs()
		return fmt.Sprintf("binding: ABANDON %s: no handoff (release %s alone, every installed file at the installer's bytes); open rows exactly machine %s suspended/running gen %d on its create operation %s (reservation %d vCPU/%d MiB/%d MiB, nothing released), checkpoint %s suspending (suspend %s, no receipt, reservation %d MiB), no attempt, retirement, disposal or policy; helper owner %s with exactly its launch records %v, the retained intent %s decoded equal to the CP's suspend command, the empty capture %s and the dead jail's snapshot outputs (owner %d:%d, memory %d bytes, state %d bytes); drain without %v (the dead pool claim %s recorded), not moved (no 02q on the read-only lab filesystem); special files only the stopped-jail set below %s, idle; the owner's guest images verified in place, not copied",
			a.Name, filepath.Dir(helperAExe()), a.Machine, a.MachineGeneration, a.Owner, a.VCPUs, a.MemoryMiB, a.MachineDiskMiB, a.Checkpoint, a.SuspendOp, a.CheckpointMiB, a.Owner, a.OwnerRecords, suspendIntentRel(a), suspendCaptureRel(a),
			uid, gid, a.SnapshotMemoryBytes, a.Cold.SnapshotStateBytes, abandonSkip(a), a.Cold.HeldClaim, abandonJail(workspaceRel+"/fleet", a))
	}
	if a := s.Abandon; a != nil && a.Kind == AbandonSuspending {
		return fmt.Sprintf("binding: ABANDON %s: no handoff (release %s alone, every installed file at the installer's bytes); open rows exactly machine %s suspended/running gen %d on its create operation %s (reservation %d vCPU/%d MiB/%d MiB, nothing released), checkpoint %s suspending (suspend %s, no receipt, reservation %d MiB), no attempt, retirement, disposal or policy; helper owner %s with exactly its launch records %v, the retained intent %s decoded equal to the CP's suspend command, the empty capture %s and the jail's snapshot outputs (memory %d bytes, state at most %d); drain without %v (the live pool allocation %s held), moved by rename to %s/%s before 03; special files only the stopped-jail set below %s, held by the live VMM only until 02 and idle after; the owner's guest images verified in place, not copied",
			a.Name, filepath.Dir(helperAExe()), a.Machine, a.MachineGeneration, a.Owner, a.VCPUs, a.MemoryMiB, a.MachineDiskMiB, a.Checkpoint, a.SuspendOp, a.CheckpointMiB, a.Owner, a.OwnerRecords, suspendIntentRel(a), suspendCaptureRel(a),
			a.SnapshotMemoryBytes, a.SnapshotStateMaxBytes, abandonSkip(a), heldClaim(), labMount(), a.Quarantine, abandonJail(workspaceRel+"/fleet", a))
	}
	if a := s.Abandon; a != nil {
		return fmt.Sprintf("binding: ABANDON %s: no handoff (release %s alone, every installed file at the installer's bytes); open rows exactly machine %s running/resuming gen %d (reservation %d vCPU/%d MiB/%d MiB), checkpoint %s resume_retiring (suspend %s, reservation %d MiB), claimed resume %s, admitted retirement %s (command %s) with no execution; helper owner %s ownership %s manifest %s; drain without %v, moved by rename to %s/%s before 03; special files only the idle stopped-jail set below %s (bound, not copied); the owner's guest images verified in place, not copied",
			a.Name, filepath.Dir(helperAExe()), a.Machine, a.MachineGeneration, a.VCPUs, a.MemoryMiB, a.MachineDiskMiB, a.Checkpoint, a.SuspendOp, a.CheckpointMiB, a.ResumeOp, a.Retirement, a.RetirementCommandSHA, a.Owner, a.OwnershipFileSHA256, a.ManifestSHA256, abandonSkip(a), labMount(), a.Quarantine, abandonJail(workspaceRel+"/fleet", a))
	}
	return "binding: " + handoff
}

// faultSettledNames lists the settled records' checkpoint IDs in spec order.
func faultSettledNames(s *M5Spec) []string {
	out := make([]string, 0, len(s.FaultSettled))
	for _, r := range s.FaultSettled {
		out = append(out, r.Checkpoint)
	}
	return out
}

// m5Allowlist is r3's archive order for the M5 installation: the lab
// filesystem's trees (node state, installer and forwarding journals, runtime
// workspace) are not renamed but copied (stepLabArchive), and the delivery,
// handoff and G4 fault work directories are archived beside the install tool.
func m5Allowlist() []EntrySpec {
	etc, opt, varlib := Anchors[0], Anchors[1], Anchors[2]
	out := []EntrySpec{
		{Source: SSHDFragment, Target: etc + "/sshd-fragment.conf", Origin: OriginTool, Mutation: sshdFragment},
		{Source: ForwardHome, Target: varlib + "/forward-home", Origin: OriginTool, Mutation: exact},
		{Source: WantsDir + "/" + CPUnit, Target: etc + "/" + CPUnit + ".enable-link", Origin: OriginTool, Link: true, Mutation: exact},
		{Source: UnitDir + "/" + CPUnit, Target: etc + "/" + CPUnit, Origin: OriginTool, Mutation: exact},
		{Source: UnitDir + "/" + NodeUnit, Target: etc + "/" + NodeUnit, Origin: OriginProduct, Mutation: exact},
		{Source: UnitDir + "/" + HelperUnit, Target: etc + "/" + HelperUnit, Origin: OriginProduct, Mutation: exact},
		{Source: UnitDir + "/" + NetworkUnit, Target: etc + "/" + NetworkUnit, Origin: OriginProduct, Mutation: exact},
		{Source: ConfigRoot, Target: etc + "/services-configuration", Origin: OriginProduct, Mutation: exact},
		{Source: InputEtc, Target: etc + "/input-configuration", Origin: OriginTool, Mutation: exact},
		{Source: CPEtc, Target: etc + "/control-plane-configuration", Origin: OriginTool, Mutation: exact},
		{Source: ReleaseRoot, Target: opt + "/services-release", Origin: OriginProduct, Mutation: exact},
		{Source: InputOpt, Target: opt + "/input-binaries", Origin: OriginTool, Mutation: exact},
		{Source: CPOpt, Target: opt + "/control-plane-binaries", Origin: OriginTool, Mutation: exact},
		{Source: ToolDir, Target: opt + "/install-tool", Origin: OriginTool, Mutation: exact},
	}
	for _, i := range m5StageRoles() {
		out = append(out, EntrySpec{Source: m5StageSource(i), Target: opt + "/" + m5StageName(i), Origin: OriginLab, Mutation: exact})
	}
	out = append(out,
		EntrySpec{Source: CADir, Target: varlib + "/server-ca", Origin: OriginTool, Mutation: exact},
		EntrySpec{Source: MountTarget, Target: varlib + "/node-mount-target", Origin: OriginProduct, Optional: true, Mutation: exact},
	)
	if consoleTail() {
		// The REV_S5 helper's guest console tail (N1, m5_console.go).
		out = append(out, consoleTailEntry(varlib))
	}
	return append(out, EntrySpec{Source: InstallState, Target: varlib + "/install-journal", Origin: OriginTool, Mutation: exact})
}
