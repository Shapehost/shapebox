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
// The M5 installation has not run yet. Its values below are SYNTHETIC: their
// shape is the G3 tool's expected output (testdata/install-m5-synthetic), and
// a pin PR from the W2-W5 evidence replaces them. Plan refuses a synthetic
// installation, so a binary built from these values can tear down nothing.

import (
	"fmt"
	"path/filepath"
)

// M5Spec is everything r4 binds beyond the r3 Installation fields.
type M5Spec struct {
	// Synthetic: the values are derived from the G3 tool, not from a run.
	Synthetic bool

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
	// useradd --system allocates the highest free system ID; r3 removed the
	// 999/988 M3 account, so the M5 account is expected there. SYNTHETIC
	// until the route-account receipt (W2) pins it.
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

// synthetic is a recognisable stand-in for a value only a run can give.
func synthetic(tag string) string { return digest([]byte("SYNTHETIC m5 " + tag)) }

// InstallM520261120 is the M5 installed-transition installation, as G3's
// expected outputs shape it. Every value marked SYNTHETIC is replaced by the
// W2 (install), W3/W4 (delivery, fault, handoff) and W5 (transition) evidence
// in a pin PR before r4 is built for M; Synthetic stays true until then.
var InstallM520261120 = &Installation{
	Name: "m5-20261120",
	// SYNTHETIC: the install day and window, and each command's start.
	Day:         "2026-11-20",
	JournalFrom: "10:00:00",
	JournalTo:   "10:30:00",
	CommandStarts: map[string]string{
		"data-fs":       "10:00:00",
		"route-account": "10:05:00",
		"cp-prepare":    "10:06:00",
		"cp-start":      "10:07:00",
		"node-prepare":  "10:09:00",
	},
	// The runbook's precondition boot (or a new boot accepted in writing);
	// the data-fs receipt must name the same boot.
	BootID:         "d7a1d856-0f6c-4926-9782-064907e41b68",
	ReservedNodeID: synthetic("node")[:32],
	DatabaseName:   "ac_m5_" + synthetic("database")[:12],
	DatabaseRole:   "ac_m5_" + synthetic("role")[:12],
	Stage:          LabRoot + "/m5-teardown-20261120",
	// The G3 tool and tests at dc9a8800 (testdata/install-m5-synthetic); the
	// G3 pin PR changes the tool, so W2's TOOL_SHA replaces these.
	ToolDir:        LabRoot + "/m5-install-b34e5e28-20261120",
	ToolSHA256:     "b34e5e28aaba2ba73b0c16bf3226e7c7e9e92c4c93bdfd3a365d709331003f66",
	ToolTestSHA256: "02958584f78bc3cc7ebfd4325cb7803018d38759b509ab85779abdf69042c903",
	// install-seal.sh makes every uploaded file root 0400.
	ToolKeyMode:   0o400,
	ToolKeySHA256: synthetic("forward key"),
	TicketSource:  LabRoot + "/m5-install-b34e5e28-20261120/node.ticket",
	// SYNTHETIC release A pins (B.2).
	CPUnitSHA256:        synthetic("cp unit"),
	ControlPlaneSHA256:  synthetic("control-plane"),
	VMCTLSHA256:         synthetic("vmctl"),
	NodeAgentSHA256:     synthetic("node-agent A"),
	FirecrackerSHA256:   "9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61",
	JailerSHA256:        "86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33",
	FragmentSHA256:      digest([]byte(fragmentText("M5", "ac-m5-forward"))),
	ServicePlanPrefix:   synthetic("service plan"),
	AuthorizedKeyPrefix: synthetic("authorized key"),
	ReceiptPrefixes: map[string]string{
		"data-fs":       synthetic("receipt data-fs"),
		"route-account": synthetic("receipt route-account"),
		"cp-prepare":    synthetic("receipt cp-prepare"),
		"cp-start":      synthetic("receipt cp-start"),
		"node-prepare":  synthetic("receipt node-prepare"),
	},
	// lab02's ssh.service was active for the 19 November install and r3.
	SSHActive:           true,
	RelayProjectPercent: 50,
	Inputs: []string{
		LabRoot + "/release-m3-5a5a5a5a-20261120",     // release A (SYNTHETIC REV_S8)
		LabRoot + "/release-m3-5b5b5b5b-20261120",     // release B (SYNTHETIC REV_T8)
		DataRoot + "/linux-images/candidate-5YNTH5x5", // minimal candidate (SYNTHETIC)
		LabRoot + "/release-v1.16.0-x86_64",           // Firecracker and jailer
	},
	Layout: m5Layout,
	M5: &M5Spec{
		Synthetic:     true,
		ImageDir:      DataRoot + "/lab-m5-workspace-fs",
		Image:         DataRoot + "/lab-m5-workspace-fs/workspace.xfs",
		ImageBytes:    65536 << 20,
		LoopDevice:    "/dev/loop1",
		FSLabel:       "ac-m5-ws",
		SharedSource:  "/dev/vdb",
		CandidateName: "candidate-5YNTH5x5",
		RootSHA256:    synthetic("root.ext4"),
		DataSHA256:    synthetic("data.ext4"),
		KernelSHA256:  "e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2",

		HelperA:                synthetic("node-agent A"),
		HelperB:                synthetic("node-agent B"),
		HandoffStage:           LabRoot + "/m5-handoff-407fc408-20261120",
		HandoffWork:            "h2",
		HandoffToolSHA256:      "407fc408beb5d655189a838c15af6aeaac7dfe65ca8b656f5ca92828f72b85ff",
		HandoffConfigSHA256:    synthetic("handoff config"),
		HandoffReceiptSHA256:   synthetic("handoff receipt"),
		TargetNodeUnitSHA256:   synthetic("target node unit"),
		TargetHelperUnitSHA256: synthetic("target helper unit"),
		TargetPreflightSHA256:  synthetic("target preflight"),

		DeliveryStage:      LabRoot + "/m5-delivery-ec0c3532-20261120",
		DeliveryToolSHA256: "ec0c353235ebdd73622ef86751b37d267cc01f45b504bf30b7af290e8a66b814",
		FaultState:         LabRoot + "/m5-g4-fault",
		FaultCheckpoint:    synthetic("checkpoint")[:32],
		FaultOwner:         synthetic("owner")[:32],
		// W3b (21 November): the fault on checkpoint bd04633b was cleared
		// before the claim and the resume launched; the record is cleared
		// and the machine is settled by stop and checkpoint-delete
		// (runbook "W3 rerun after the missed fault"). These are observed
		// values, not synthetic ones.
		FaultSettled: []FaultRecord{{Checkpoint: "bd04633b65bb4f867418af627356ca3b", Owner: "8f361c2ee9ed1fe61c872cf6a80e5748"}},

		// The runbook's success path: one machine, one source checkpoint
		// (E.4) and one successor checkpoint (K.1); one resume claimed and
		// retired never-launched (F.3/F.4) and disposed (F.5); one
		// transition attempt (I.4/I.5) with its collection (K.2) and
		// cleanup (K.3); one ordinary successor resume (K.1). Plus the W3b
		// machine settled before the rerun: its checkpoint bd04633b
		// (retired by the checkpoint-delete cleanup) and its launched
		// ordinary resume 1e58894a (no retirement, disposal or copy).
		Transition: TransitionState{
			Checkpoints: 3, ResumeAttempts: 4, ResumeRetirements: 1, ResumeDisposals: 1,
			TransitionAttempts: 1, LifecycleCollection: 1, LifecycleCleanup: 1, Preparations: 1,
		},
	},
}

// CurrentM5 is the installation the r4 command (cmd/lab-m5-teardown) binds.
var CurrentM5 = InstallM520261120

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
func m5LabStages() []string    { return []string{m5().DeliveryStage, m5().HandoffStage, m5().FaultState} }
func m5StageName(i int) string { return []string{"delivery-stage", "handoff-stage", "g4-fault"}[i] }

// discardSysfs is the loop device's discard knob that data-fs journalled.
func discardSysfs() string {
	return "/sys/block/" + filepath.Base(m5().LoopDevice) + "/queue/discard_max_bytes"
}

// m5Describe is the M5 part of PrintAllowlist.
func m5Describe() []string {
	s := m5()
	return []string{
		fmt.Sprintf("binding: lab filesystem image %s (%d bytes, fully allocated) on %s, loop %s, label %s, mounted rw,prjquota at %s (data-fs receipt; same boot only)", s.Image, s.ImageBytes, s.SharedSource, s.LoopDevice, s.FSLabel, labMount()),
		fmt.Sprintf("binding: helper handoff %s run %s (tool %s, config %s, receipt %s): node and helper units and preflight.json only as its target bytes over the installer's bytes; release %s (0555) beside %s", s.HandoffStage, s.HandoffWork, s.HandoffToolSHA256, s.HandoffConfigSHA256, s.HandoffReceiptSHA256, filepath.Dir(helperBExe()), filepath.Dir(helperAExe())),
		fmt.Sprintf("binding: transition lifecycle %+v; G4 fault %s/%s cleared (settled earlier records %v, cleared), project %d absent", s.Transition, s.FaultState, s.FaultCheckpoint, faultSettledNames(s), G4Project),
	}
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
	return []EntrySpec{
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
		{Source: m5().DeliveryStage, Target: opt + "/" + m5StageName(0), Origin: OriginLab, Mutation: exact},
		{Source: m5().HandoffStage, Target: opt + "/" + m5StageName(1), Origin: OriginLab, Mutation: exact},
		{Source: m5().FaultState, Target: opt + "/" + m5StageName(2), Origin: OriginLab, Mutation: exact},
		{Source: CADir, Target: varlib + "/server-ca", Origin: OriginTool, Mutation: exact},
		{Source: MountTarget, Target: varlib + "/node-mount-target", Origin: OriginProduct, Optional: true, Mutation: exact},
		{Source: InstallState, Target: varlib + "/install-journal", Origin: OriginTool, Mutation: exact},
	}
}
