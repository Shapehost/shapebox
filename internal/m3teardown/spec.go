// Package m3teardown is the one-run, exact-allowlisted teardown of one
// persistent M3 installation on lab02. It is bound to one host, one boot, one
// install journal (scripts/lab/m3_lab02_install.py), one control-plane
// database and one reserved node identity: the values of one Installation.
// Two installations are known: the 18 November one (torn down on 19 November
// by revision r2, kept so that its shape stays tested) and the 19 November
// fresh installation, which the command binds (Current).
//
// It stops the control-plane, node, helper and forwarding units, rolls back
// owned forwarding with the product command, takes a verified dump of the
// dedicated database (and drops it only when the reviewed plan says so),
// archives every installation path into root-only anchors with
// renameat2(RENAME_NOREPLACE) (inodes and bytes are kept, nothing is
// unlinked), removes the sshd fragment and the three service accounts, and
// never touches the shared object store, PostgreSQL itself, the release or
// candidate inputs, or any other service.
package m3teardown

import (
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
)

const (
	Hostname = "agents-cloud-m0-02"
	VMUUID   = "cb9d447f-5fc1-4e42-9358-4db0d7925d83"
	NodePool = "lab"

	// Version 2 adds the installation name, the receipt-bound control-plane
	// account and the relay share (revision r3).
	ManifestVersion = 2
	ReceiptVersion  = 2
	manifestName    = "manifest.json"
	lockName        = "lock"
	receiptName     = "complete.json"
	stepsDirName    = "steps"
	dumpName        = "database.dump"
	dumpPartialName = "database.dump.partial"
	maxInventory    = 32768
	maxFileBytes    = 2 << 30
	maxDumpBytes    = 1 << 30
	maxPrivateJSON  = 8 << 20
	anchorOwnerName = "owner.json"
	anchorCreating  = ".creating"

	UnitDir     = "/etc/systemd/system"
	WantsDir    = UnitDir + "/multi-user.target.wants"
	CPUnit      = "agents-cloud-control-plane.service"
	NodeUnit    = "agents-cloud-node.service"
	HelperUnit  = "agents-cloud-helper.service"
	NetworkUnit = "agents-cloud-network.service"
	SSHUnit     = "ssh.service"
	// Unrelated units whose identity must not change during the run.
	ObjectStoreUnit = "agents-cloud-local-object-store.service"
	PostgresUnit    = "postgresql@16-main.service"
	CPPort          = 18443

	// Paths created by the install tool in every installation (the tool
	// directory is per installation: Installation.ToolDir; the paths that
	// differ between the M3 and the M5 tool are in Layout).
	CPEtc           = "/etc/agents-cloud"
	CPPriv          = CPEtc + "/private"
	CPConfig        = CPEtc + "/control-plane.json"
	CPOpt           = "/opt/agents-cloud"
	ControlPlaneExe = CPOpt + "/bin/control-plane"
	VMCTL           = CPOpt + "/bin/vmctl"
	RunSSHD         = "/run/sshd"
	InputEtc        = "/etc/agents-cloud-input"
	InputOpt        = "/opt/agents-cloud-input"
	DataRoot        = "/var/lib/agents-cloud"
	LabRoot         = "/opt/agents-cloud-lab"
	DesktopImages   = DataRoot + "/desktop-images"

	// Paths created by the product installer (vmctl node service-apply).
	ConfigRoot       = "/etc/agents-cloud-services"
	ReleaseRoot      = "/opt/agents-cloud-services"
	MountTarget      = "/var/lib/agents-cloud-node"
	NetworkConfig    = ConfigRoot + "/network.json"
	HelperConfig     = ConfigRoot + "/helper.json"
	HelperRuntimeDir = "/run/agents-cloud-helper"
	NodeCredentials  = "/run/credentials/" + NodeUnit

	// Accounts. The forwarding account (useradd --system) was 999/988 in
	// both installations and is bound exactly; the node account's IDs are
	// the tool's NODE_UID. The control-plane account comes from the
	// release's sysusers line, which asks for 61003; that ID belongs to the
	// lab object store, so systemd-sysusers allocates a free system ID. Its
	// IDs are read from the installation's cp-prepare receipt at plan time,
	// checked (validCPAccount) and bound into the manifest.
	CPUser       = "agents-cloud-cp"
	CPGecos      = "Agents Cloud control plane"
	NodeUser     = "agents-cloud"
	NodeUID      = 61002
	NodeGID      = 61002
	NoHome       = "/nonexistent"
	NoLogin      = "/usr/sbin/nologin"
	SmokeUID     = 61001
	ObjectStoreU = 61003

	RuntimeUIDBase  = 200000
	RuntimeUIDCount = 100

	ParentQuarantinedVMUUID = "7d884427-4524-4109-a73b-fc847229a72d"
)

const (
	FirecrackerName = "firecracker-v1.16.0-x86_64"
	JailerName      = "jailer-v1.16.0-x86_64"
)

// Installation is everything that differs between two runs of the install
// tool on lab02. Full hashes come from the reviewed tool, the signed release
// manifest and the installation's own receipts; a value recorded only as an
// 8-hex prefix in a report is checked as a prefix, and plan records the full
// value in the manifest.
type Installation struct {
	// Name is the archive suffix of the anchors and the anchor owner records.
	Name string
	// Day is the UTC day of every install journal line. JournalFrom and
	// JournalTo, when set, bound the lines to the installation window.
	Day         string
	JournalFrom string
	JournalTo   string
	// CommandStarts, when set, is each journalling command's start
	// ("HH:MM:SS" UTC on Day): the guest clock the install payload printed
	// just before it ran the tool. A command's lines must lie between its own
	// start and the next command's start (the last: JournalTo).
	CommandStarts map[string]string
	// BootID is the boot on which the installation ran service-apply. The
	// forwarding journal is per boot, so any other boot is refused.
	BootID         string
	ReservedNodeID string
	DatabaseName   string
	DatabaseRole   string
	// Stage is created by the operator (root 0700) before plan. It holds the
	// staged binary directory, the optional revocation decision and the
	// teardown state (manifest, step journal, database dump, receipt).
	Stage string
	// ToolDir is the operator's upload directory for the install tool.
	ToolDir        string
	ToolSHA256     string
	ToolTestSHA256 string
	// ToolKeyMode is the mode of the uploaded public key (0666 as uploaded on
	// 18 November; sealed root 0400 by install-seal.sh on 19 November).
	ToolKeyMode   uint32
	ToolKeySHA256 string
	// TicketSource is the uploaded ticket that node-prepare removed, when
	// the installation recorded it ("" = bound from the journal only).
	TicketSource string

	CPUnitSHA256       string
	ControlPlaneSHA256 string
	VMCTLSHA256        string
	NodeAgentSHA256    string
	FirecrackerSHA256  string
	JailerSHA256       string
	FragmentSHA256     string

	// JournalPrefix is the recorded install journal hash (prefix); "" when
	// the installation did not record it.
	JournalPrefix       string
	ServicePlanPrefix   string
	AuthorizedKeyPrefix string
	ReceiptPrefixes     map[string]string

	// SSHActive: ssh.service was active at route-account, so the tool
	// reloaded it (journal "reload") instead of creating /run/sshd.
	SSHActive bool
	// RunSSHDFound: ssh.service was inactive at route-account, but /run/sshd
	// was already there, so the tool neither created it (receipt
	// run_sshd_created false, no "directory /run/sshd" journal line) nor
	// reloaded ssh.service. It is only meaningful with SSHActive false (W2‴:
	// MC-R r4's plan had made /run/sshd on that boot and left it in place).
	// /run/sshd is left in place in both inactive shapes.
	RunSSHDFound bool
	// RelayProjectPercent is the node relay share the tool wrote into
	// node.json and recorded in node-prepare (0: the tool wrote none).
	RelayProjectPercent int
	// Inputs are the release and candidate directories the installation
	// used. They stay; plan requires them and every guard keeps their direct
	// children unchanged.
	Inputs []string
	// Layout is the install tool's path set; nil is the M3 tool's (r2, r3).
	Layout *Layout
	// M5, when set, is the M5 installed-transition installation (revision
	// r4): the lab filesystem, the same-boot helper handoff and the
	// transition lifecycle. nil for the M3 installations.
	M5 *M5Spec
}

// Layout is every path, name and account that differs between the M3 tool
// (scripts/lab/m3_lab02_install.py) and the M5 tool
// (scripts/lab/m5_lab02_install.py).
type Layout struct {
	// Label names the tool in the sshd fragment and the scope ("M3", "M5").
	Label          string
	InstallState   string
	CADir          string
	ForwardHome    string
	SSHDFragment   string
	ForwardUser    string
	ForwardUID     uint32
	ForwardGID     uint32
	RuntimeRoot    string
	NodeState      string
	ServiceJournal string
	NetworkJournal string
	ToolName       string
	ToolTestName   string
	KeyName        string
	KeyComment     string
	// DBPrefix is the tool's random database/role prefix ("ac_m3_").
	DBPrefix string
}

// m3Layout is the M3 tool's layout, shared by the 18 and 19 November
// installations (the r2 and r3 constants).
var m3Layout = &Layout{
	Label:          "M3",
	InstallState:   "/var/lib/agents-cloud-m3",
	CADir:          "/var/lib/agents-cloud-m3-ca",
	ForwardHome:    "/var/lib/agents-cloud-m3-forward",
	SSHDFragment:   "/etc/ssh/sshd_config.d/40-agents-cloud-m3-forward.conf",
	ForwardUser:    "ac-m3-forward",
	ForwardUID:     999,
	ForwardGID:     988,
	RuntimeRoot:    DataRoot + "/m3-desktop-runtime",
	NodeState:      DataRoot + "/service-agent",
	ServiceJournal: DataRoot + "/service-install",
	NetworkJournal: DataRoot + "/service-network",
	ToolName:       "m3_lab02_install.py",
	ToolTestName:   "test_m3_lab02_install.py",
	KeyName:        "m3-forward.pub",
	KeyComment:     "m3-forward",
	DBPrefix:       "ac_m3_",
}

func (in *Installation) layout() *Layout {
	if in.Layout != nil {
		return in.Layout
	}
	return m3Layout
}

// Install20261118 is the 18 November installation (release f0544afa,
// candidate-bXdzgpYY, node a29b9f46…), torn down on 19 November by r2. Its
// values are the r2 constants; testdata/install-20261118 freezes its inputs.
var Install20261118 = &Installation{
	Name:                "m3-20261118",
	Day:                 "2026-11-18",
	BootID:              "d7a1d856-0f6c-4926-9782-064907e41b68",
	ReservedNodeID:      "a29b9f4691c8a799a6e3359ac8bf3351",
	DatabaseName:        "ac_m3_fc288b41952c",
	DatabaseRole:        "ac_m3_1bb86ccdff71",
	Stage:               LabRoot + "/m3-teardown-20261118",
	ToolDir:             LabRoot + "/m3-install-6754ca3c-20261118",
	ToolSHA256:          "6754ca3cc0ed28b6c84eaf74c20def98e391bc01fa99bf77a64e3a9ec8ed00a4",
	ToolTestSHA256:      "3b5c99ea7b6bc35d6b022801133e44d81419a0d63e81a668f43a00f54e600966",
	ToolKeyMode:         0o666,
	CPUnitSHA256:        "6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696",
	ControlPlaneSHA256:  "186efc53ebe7c140005cffb303e5535d1c6071d0532331b69809304d8e58feb6",
	VMCTLSHA256:         "47ea4c99bc67740045583b36212be0552556f185c6e28a94b84c54ae11571b79",
	NodeAgentSHA256:     "5a629e1deb65bfcf576a72bfaa056386b4821c01e73a22edbdb2b085572a6318",
	FirecrackerSHA256:   "9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61",
	JailerSHA256:        "86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33",
	FragmentSHA256:      "2fd3c295f3f65daff874322d555e3f934b86f8e6a1aa2e40dc7c5ed452abf753",
	JournalPrefix:       "9453a695",
	ServicePlanPrefix:   "c9f6710b",
	AuthorizedKeyPrefix: "297bfb6a",
	ReceiptPrefixes: map[string]string{
		"route-account": "12048bc9",
		"cp-prepare":    "25c39b6e",
		"cp-start":      "2e6064c6",
		"node-prepare":  "38d86803",
	},
	Inputs: []string{LabRoot + "/release-m3-f0544afa-20261117", DesktopImages + "/candidate-bXdzgpYY"},
}

// Install20261119 is the 19 November fresh installation (fresh-cycle phase
// D: release 85718976, candidate-tdhzf2wX, node fb235e48…, revoked in F/C).
// The receipt, authorized-key, service-plan and public-key hashes are the
// full values the install tool and the payloads printed
// (docs/reports/m3-lab02-fresh-install-2026-11-19.md); the journal's hash was
// not recorded, so its exact line sequence, its window and the full receipt
// hashes bind it, and plan prints its full hash for review.
// testdata/install-20261119 freezes the tool (f18bcf15…) and its inputs.
var Install20261119 = &Installation{
	Name:                "m3-20261119",
	Day:                 "2026-11-19",
	JournalFrom:         "11:41:00",
	JournalTo:           "11:48:00",
	BootID:              "d7a1d856-0f6c-4926-9782-064907e41b68",
	ReservedNodeID:      "fb235e48527d8c1a2f7c2796216921b7",
	DatabaseName:        "ac_m3_dcaab8a3b8ff",
	DatabaseRole:        "ac_m3_0efe0a077c80",
	Stage:               LabRoot + "/m3-teardown-20261119",
	ToolDir:             LabRoot + "/m3-install-f18bcf15-20261119",
	ToolSHA256:          "f18bcf15d4b5e99285828905e0e8aeb5ee35e16f96de31422f8275d7bf0188ee",
	ToolTestSHA256:      "13386d66164db140dd30b2ce2953c3ae6a9a9b65666349a505bc96c079ef2589",
	ToolKeyMode:         0o400,
	ToolKeySHA256:       "b3695e28eb687a3020afe44cdc5be41068fc59fe168b2822d0483064cecd4b64",
	TicketSource:        LabRoot + "/m3-install-f18bcf15-20261119/node.ticket",
	CPUnitSHA256:        "6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696",
	ControlPlaneSHA256:  "9b0be3d47e4c2891fbaf84a509a862a68c0c3eab0dd3d4975ca41d084cbb464c",
	VMCTLSHA256:         "788aacdb4f466d6da3b91c462408963c08098cc9a4f1c4568ff063a8a39e7b00",
	NodeAgentSHA256:     "5081e3da6d4b1f6d14555acb74a80a182b10405bd5b9699baf7b1afb76fb449f",
	FirecrackerSHA256:   "9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61",
	JailerSHA256:        "86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33",
	FragmentSHA256:      "2fd3c295f3f65daff874322d555e3f934b86f8e6a1aa2e40dc7c5ed452abf753",
	ServicePlanPrefix:   "784982662603192a655e8d887ccf2568f3897ee082cc6fd8c1b24ea7eb767779",
	AuthorizedKeyPrefix: "9834482b7b01af1e2089951d68002791db2d8f5c9aa7bc18bde339423074895d",
	ReceiptPrefixes: map[string]string{
		"route-account": "bd40d0f0c286f41d4975bf9950bfe2375af4ebf4c3179f5a8a220c3f1db524bb",
		"cp-prepare":    "05584b0adb0c9bd5d6fe0daf6b4cb8dd0d9faf53b21f31edd4a4d2b638016c1d",
		"cp-start":      "45a499052a5089b394b17a1d186885cc562fe8e041050aabd5796fc025626dd4",
		"node-prepare":  "57e7f3b2ca1d1591752b8a29d1e6d5f61019f4129dd712a2ae726e0146c3dea6",
	},
	SSHActive:           true,
	RelayProjectPercent: 50,
	Inputs:              []string{LabRoot + "/release-m3-85718976-20261119", DesktopImages + "/candidate-tdhzf2wX"},
	// The guest times each install payload printed just before it ran the
	// tool (the private D evidence, <install dir>/<command>/output.txt line
	// 2; cp-start and node-prepare also in the install report, steps 5 and
	// 10). The route tests (11:42:58–11:43:01) fall between route-account
	// and cp-prepare, as they should.
	CommandStarts: map[string]string{
		"route-account": "11:42:39",
		"cp-prepare":    "11:43:20",
		"cp-start":      "11:43:38",
		"node-prepare":  "11:44:49",
	},
}

// Current is the installation the command tears down.
var Current = Install20261119

// The selected installation's values. Use sets every one of them; nothing
// else assigns them outside package tests.
var (
	selected *Installation

	ArchiveID      string
	BootID         string
	ReservedNodeID string
	DatabaseName   string
	DatabaseRole   string
	Stage          string
	StateDir       string
	DecisionFile   string
	ToolDir        string

	ToolSHA256          string
	ToolTestSHA256      string
	CPUnitSHA256        string
	ControlPlaneSHA256  string
	VMCTLSHA256         string
	NodeAgentSHA256     string
	FirecrackerSHA256   string
	JailerSHA256        string
	FragmentSHA256      string
	JournalPrefix       string
	ServicePlanPrefix   string
	AuthorizedKeyPrefix string
	ReceiptPrefixes     map[string]string

	// The selected installation's layout (Layout). The forwarding account
	// was 999/988 in both M3 installations and is bound exactly.
	InstallState   string
	InstallJournal string
	CADir          string
	ForwardHome    string
	SSHDFragment   string
	ForwardUser    string
	ForwardUID     uint32
	ForwardGID     uint32
	RuntimeRoot    string
	NodeState      string
	ServiceJournal string
	NetworkJournal string
	FragmentText   string

	// Anchors are the per-filesystem root-owned 0700 archive locations (the
	// e604 and d03d pattern) with this installation's own suffix.
	Anchors []string
	// LeftInPlace are host changes the install tool recorded that the
	// teardown deliberately does not reverse, with the reason.
	LeftInPlace map[string]string
)

func init() { Use(Current) }

// Use binds the package to one installation. The command binds Current once
// at start; package tests switch between the known installations.
func Use(in *Installation) {
	selected = in
	coldLoop = ""
	acceptedBoot, acceptedBootSHA256 = "", ""
	lossDecisionSHA256 = ""
	useStagedVMCTL(in)
	ArchiveID = in.Name
	BootID = in.BootID
	ReservedNodeID = in.ReservedNodeID
	DatabaseName = in.DatabaseName
	DatabaseRole = in.DatabaseRole
	Stage = in.Stage
	StateDir = in.Stage + "/state"
	DecisionFile = in.Stage + "/revocation-decision.json"
	ToolDir = in.ToolDir
	ToolSHA256 = in.ToolSHA256
	ToolTestSHA256 = in.ToolTestSHA256
	CPUnitSHA256 = in.CPUnitSHA256
	ControlPlaneSHA256 = in.ControlPlaneSHA256
	VMCTLSHA256 = in.VMCTLSHA256
	NodeAgentSHA256 = in.NodeAgentSHA256
	FirecrackerSHA256 = in.FirecrackerSHA256
	JailerSHA256 = in.JailerSHA256
	FragmentSHA256 = in.FragmentSHA256
	JournalPrefix = in.JournalPrefix
	ServicePlanPrefix = in.ServicePlanPrefix
	AuthorizedKeyPrefix = in.AuthorizedKeyPrefix
	ReceiptPrefixes = map[string]string{}
	for k, v := range in.ReceiptPrefixes {
		ReceiptPrefixes[k] = v
	}
	l := in.layout()
	InstallState, InstallJournal = l.InstallState, l.InstallState+"/journal.jsonl"
	CADir, ForwardHome, SSHDFragment = l.CADir, l.ForwardHome, l.SSHDFragment
	ForwardUser, ForwardUID, ForwardGID = l.ForwardUser, l.ForwardUID, l.ForwardGID
	RuntimeRoot, NodeState, ServiceJournal, NetworkJournal = l.RuntimeRoot, l.NodeState, l.ServiceJournal, l.NetworkJournal
	FragmentText = fragmentText(l.Label, l.ForwardUser)
	ownedCgroups = []string{"/system.slice/" + CPUnit, "/system.slice/" + HelperUnit, "/system.slice/" + NodeUnit, "/system.slice/" + NetworkUnit, "/agents-cloud-m0", "/agents-cloud-helper-smoke", "/agents-cloud-helper-persistent", fmt.Sprintf("/user.slice/user-%d.slice", ForwardUID)}
	dbIdent = regexp.MustCompile(`^` + regexp.QuoteMeta(l.DBPrefix) + `[0-9a-f]{12}$`)
	scope = "archive the persistent " + l.Label + " lab02 installation; dump its database; keep the object store, PostgreSQL, release and candidate inputs"
	Anchors = []string{
		"/etc/.agents-cloud-recovery-" + in.Name,
		"/opt/.agents-cloud-recovery-" + in.Name,
		"/var/lib/.agents-cloud-recovery-" + in.Name,
		DataRoot + "/.recovery-" + in.Name,
	}
	LeftInPlace = map[string]string{}
	if in.RunSSHDFound {
		LeftInPlace[RunSSHD] = "tmpfs privilege-separation directory route-account found already present, adopted by ssh.service (RuntimeDirectory)"
	} else if !in.SSHActive {
		LeftInPlace[RunSSHD] = "tmpfs privilege-separation directory adopted by ssh.service (RuntimeDirectory)"
	}
}

// runSSHDCreated is the route-account receipt's run_sshd_created for in:
// true only when ssh.service was inactive and /run/sshd was absent.
func (in *Installation) runSSHDCreated() bool { return !in.SSHActive && !in.RunSSHDFound }

// Selected is the bound installation.
func Selected() *Installation { return selected }

// fragmentText is the exact sshd fragment that route-account writes for the
// given tool label ("M3" or "M5") and forwarding account; FragmentText is the
// selected installation's.
func fragmentText(label, user string) string {
	return "# agents-cloud " + label + " lab02 forwarding account: local forward to the CP origin only.\n" +
		"Match User " + user + "\n" +
		"    AuthenticationMethods publickey\n" +
		"    PasswordAuthentication no\n" +
		"    KbdInteractiveAuthentication no\n" +
		"    AllowTcpForwarding local\n" +
		"    PermitOpen 127.0.0.1:18443\n" +
		"    PermitListen none\n" +
		"    AllowStreamLocalForwarding no\n" +
		"    AllowAgentForwarding no\n" +
		"    X11Forwarding no\n" +
		"    PermitTunnel no\n" +
		"    PermitTTY no\n" +
		"    PermitUserRC no\n" +
		"    ForceCommand /usr/bin/false\n"
}

type mutation string

const (
	exact            mutation = "exact"
	sshdFragment     mutation = "sshd_fragment_removed"
	forwardingRolled mutation = "forwarding_rolled_back"
	// serviceState trees are written by the running node and helper (for
	// example hourly certificate rotation); their exact inventory is taken
	// again once every service has stopped and archived as settled.
	serviceState mutation = "settled_after_stop"
)

// Origin says who created an entry: the M3 install tool (its journal binds
// the exact tree) or the product installer (its completion journal binds the
// installed files).
type Origin string

const (
	OriginTool    Origin = "m3_install_tool"
	OriginProduct Origin = "product_service_install"
	// OriginLab is an M5 lab work directory (delivery, handoff, G4 fault).
	OriginLab Origin = "m5_lab_stage"
)

// EntrySpec is one fixed archive move. Nothing outside this list is moved.
type EntrySpec struct {
	Source   string   `json:"source"`
	Target   string   `json:"target"`
	Origin   Origin   `json:"origin"`
	Link     bool     `json:"link"`
	Optional bool     `json:"optional"`
	Mutation mutation `json:"mutation"`
}

// Allowlist is the exact archive order: route first, then units and
// configuration, binaries, CA and state, and the install journal last.
func Allowlist() []EntrySpec {
	if m5() != nil {
		return m5Allowlist()
	}
	etc, opt, varlib, data := Anchors[0], Anchors[1], Anchors[2], Anchors[3]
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
		{Source: CADir, Target: varlib + "/server-ca", Origin: OriginTool, Mutation: exact},
		{Source: MountTarget, Target: varlib + "/node-mount-target", Origin: OriginProduct, Optional: true, Mutation: exact},
		{Source: NodeState, Target: data + "/service-agent", Origin: OriginProduct, Mutation: serviceState},
		{Source: ServiceJournal, Target: data + "/service-install", Origin: OriginProduct, Mutation: exact},
		{Source: NetworkJournal, Target: data + "/service-network", Origin: OriginProduct, Mutation: forwardingRolled},
		{Source: RuntimeRoot, Target: data + "/m3-desktop-runtime", Origin: OriginTool, Mutation: serviceState},
		{Source: InstallState, Target: varlib + "/install-journal", Origin: OriginTool, Mutation: exact},
	}
}

// AccountSpec is one exact account the teardown removes, in order.
type AccountSpec struct {
	Name  string `json:"name"`
	UID   uint32 `json:"uid"`
	GID   uint32 `json:"gid"`
	Gecos string `json:"gecos"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

// Accounts is the exact removal order, with the control-plane account's IDs
// as bound from the installation's cp-prepare receipt.
func Accounts(cp AccountSpec) []AccountSpec {
	return []AccountSpec{
		{ForwardUser, ForwardUID, ForwardGID, "", ForwardHome, NoLogin},
		cp,
		{NodeUser, NodeUID, NodeGID, "", NoHome, NoLogin},
	}
}

// cpAccount is the control-plane account spec for receipt-bound IDs.
func cpAccount(uid, gid uint32) AccountSpec {
	return AccountSpec{CPUser, uid, gid, CPGecos, NoHome, NoLogin}
}

// systemID is a free system ID that systemd-sysusers or useradd --system can
// allocate (SYS_UID_MIN 100 .. SYS_UID_MAX 999 on lab02's Ubuntu).
func systemID(id uint32) bool { return id >= 100 && id <= 999 }

// validCPAccount accepts only the control-plane account with system IDs that
// no other teardown or lab account holds: not the forwarding account's, not
// the node, smoke or runtime IDs, and never the object store's 61003 (which
// the sysusers line requests and which therefore must not be adopted).
func validCPAccount(a AccountSpec) bool {
	if a != cpAccount(a.UID, a.GID) || !systemID(a.UID) || !systemID(a.GID) {
		return false
	}
	return a.UID != ForwardUID && a.GID != ForwardGID
}

// fixedAccount reports whether spec is one of the three accounts this
// teardown may observe or remove, in its only accepted form.
func fixedAccount(spec AccountSpec) bool {
	switch spec.Name {
	case ForwardUser:
		return spec == AccountSpec{ForwardUser, ForwardUID, ForwardGID, "", ForwardHome, NoLogin}
	case NodeUser:
		return spec == AccountSpec{NodeUser, NodeUID, NodeGID, "", NoHome, NoLogin}
	case CPUser:
		return validCPAccount(spec)
	}
	return false
}

func fixedAccountName(name string) bool {
	return name == ForwardUser || name == CPUser || name == NodeUser
}

// Units the teardown stops, in order, then archives.
var installUnits = []string{NodeUnit, HelperUnit, NetworkUnit, CPUnit}

// preservedListings are the directories whose direct children must be
// unchanged except for the allowlisted sources leaving and the anchors
// arriving, plus the installation's release and candidate directories. /etc
// is excluded because account removal rewrites the passwd files.
func preservedListings() []string {
	if m5() != nil {
		// The lab filesystem's two directories under DataRoot are removed
		// (volatileNames); the four inputs stay.
		return append([]string{"/opt", LabRoot, "/var/lib", DataRoot, UnitDir, WantsDir, "/etc/ssh/sshd_config.d", DataRoot + "/linux-images"}, selected.Inputs...)
	}
	return append([]string{"/opt", LabRoot, "/var/lib", DataRoot, UnitDir, WantsDir, "/etc/ssh/sshd_config.d"}, selected.Inputs...)
}

// PrintAllowlist writes the exact static scope without touching the host.
func PrintAllowlist(w io.Writer) {
	in := selected
	journal := "sha256 not recorded: exact sequence"
	if JournalPrefix != "" {
		journal = "sha256 " + JournalPrefix + "…"
	}
	if in.JournalFrom != "" {
		journal += fmt.Sprintf(", lines %sT%sZ..%sT%sZ", in.Day, in.JournalFrom, in.Day, in.JournalTo)
		if len(in.CommandStarts) != 0 {
			starts := make([]string, 0, len(journalCommandsFor()))
			for _, c := range journalCommandsFor() {
				starts = append(starts, c+" "+in.CommandStarts[c])
			}
			journal += " (each command from its recorded start: " + strings.Join(starts, ", ") + ")"
		}
		journal += ", each line in the install tool's exact byte form"
	} else {
		journal += ", lines on " + in.Day
	}
	fmt.Fprintf(w, "installation: %s\n", in.Name)
	if coldForm() != nil {
		fmt.Fprintf(w, "scope: one-run teardown of the persistent %s installation on %s uuid %s boot %s (installed on boot %s; post-reset form)\n", in.layout().Label, Hostname, VMUUID, runBootLabel(), BootID)
	} else {
		fmt.Fprintf(w, "scope: one-run teardown of the persistent %s installation on %s uuid %s boot %s\n", in.layout().Label, Hostname, VMUUID, BootID)
	}
	if m5() != nil {
		for _, p := range m5().Pending {
			fmt.Fprintf(w, "PENDING %s: %s (%s); plan refuses until the r4 pin PR fills it\n", p.Window, p.Field, p.Source)
		}
		for _, l := range m5Describe() {
			fmt.Fprintln(w, l)
		}
	}
	fmt.Fprintf(w, "binding: install journal %s (%d lines, %s), install tool %s sha256 %s, node %s pool %s\n", InstallJournal, len(ExpectedJournal()), journal, ToolDir, ToolSHA256, ReservedNodeID, NodePool)
	fmt.Fprintf(w, "binding: route-account %s; node-prepare relay_project_percent %s\n", routeShape(in), relayShape(in))
	fmt.Fprintf(w, "precondition: database %s (role %s) read-only snapshot: no undeleted machine, zero unreleased machine/checkpoint/snapshot/publication/transfer holds, no open checkpoint, exactly node %s\n", DatabaseName, DatabaseRole, ReservedNodeID)
	fmt.Fprintf(w, "precondition: node revoked (--revocation revoked: observed Revoked in that snapshot; no revocation step), or --revocation not-reached with a reviewed decision record under %s\n", Stage)
	fmt.Fprintf(w, "precondition: %s active and running its exact identity, or (revoked only) stopped with no process: inactive/dead, failed/failed or activating/auto-restart; %s active and running, or inactive/dead\n", NodeUnit, HelperUnit)
	fmt.Fprintf(w, "step 01-node-stop: systemctl stop %s (exe %s/releases/%s/node-agent); reset-failed if it is failed with no process\n", NodeUnit, ReleaseRoot, NodeAgentSHA256)
	fmt.Fprintf(w, "step 02-helper-stop: systemctl stop %s\n", HelperUnit)
	if op := stagedClaim(); op != "" {
		fmt.Fprintf(w, "step %s: after 01 and 02, release exactly the planned staged pool allocation %s with the product's Close (identity checks, the released record) and delete its namespace ac-persistent-%s; then no managed namespace or firewall rule, the runtime cgroup gone and the unmodified forwarding check; a partial state refuses\n", stepStagedRelease, op, op)
	}
	if coldLoss() {
		fmt.Fprintf(w, "step 03-forwarding-rollback: no network-recover (nothing was prepared on boot %s): the post-reboot forwarding check against the service plan equal to the plan's snapshot, the runtime residue check (no runtime cgroup process, no owned namespace), no managed namespace or firewall rule (the workspace and the forwarding journal are in the unread lab image)\n", runBootLabel())
	} else if coldForm() != nil {
		fmt.Fprintf(w, "step 03-forwarding-rollback: no network-recover (nothing was prepared on boot %s): the post-reboot forwarding check equal to the plan's snapshot, the runtime drain without %v with the dead claim recorded, no managed namespace or firewall rule, the forwarding journal unchanged\n", runBootID(), abandonSkip(m5Abandon()))
	} else if TakesStagedVMCTL() {
		fmt.Fprintf(w, "step 03-forwarding-rollback: %s node network-recover --config %s (the staged vmctl: root:root 0500 single-link, sha256 = plan's --vmctl-sha256, bound in the manifest and re-verified before it runs; the installed %s sha256 %s is verified and not executed; boot %s only)\n", StagedVMCTL, NetworkConfig, VMCTL, VMCTLSHA256, BootID)
	} else {
		fmt.Fprintf(w, "step 03-forwarding-rollback: %s node network-recover --config %s (vmctl sha256 %s; boot %s only)\n", VMCTL, NetworkConfig, VMCTLSHA256, BootID)
	}
	fmt.Fprintf(w, "step 04-network-unit-stop: systemctl stop %s (no ExecStop)\n", NetworkUnit)
	fmt.Fprintf(w, "step 05-cp-stop: systemctl stop %s (exe %s sha256 %s); 127.0.0.1:%d must stop listening\n", CPUnit, ControlPlaneExe, ControlPlaneSHA256, CPPort)
	fmt.Fprintf(w, "step 06-paths-settled: read-only database snapshot must still equal the plan; every allowlisted tree re-inventoried; node state and runtime workspace recorded as settled, all others must equal the plan\n")
	fmt.Fprintf(w, "step 07-database-dump: pg_dump --format=custom %s -> %s/%s (root 0400, pg_restore --list verified)\n", DatabaseName, StateDir, dumpName)
	fmt.Fprintf(w, "step 08-database: keep (default) | drop: DROP DATABASE %q; DROP ROLE %q only after 07 and only when the reviewed plan says drop\n", DatabaseName, DatabaseRole)
	fmt.Fprintf(w, "step 09-anchors: %s\n", strings.Join(Anchors, " "))
	if coldLoss() {
		fmt.Fprintf(w, "step %s: NOT ARCHIVED (accept-loss route): record that the contents of %s are not archived, with the manifest's statement and the loss decision digest; copy nothing\n", stepLabArchive, m5().Image)
		fmt.Fprintf(w, "step %s and %s: none (the accept-loss route never mounted or attached the image)\n", stepLabUnmount, stepLabDetach)
		fmt.Fprintf(w, "step %s: after 08 and the dump re-verified on disk against 07's record, and only if no loop device holds the image and nothing is mounted: unlink %s (the planned inode, its stat identity re-checked); the data XFS free space must rise by %d bytes (less %d); the data XFS is never unmounted\n", stepLabImage, m5().Image, m5().ImageBytes, freedSlackBytes)
		fmt.Fprintf(w, "step %s: rmdir %s %s\n", stepLabDirs, m5().ImageDir, labMount())
	} else if m5() != nil {
		fmt.Fprintf(w, "step %s: copy the settled lab filesystem %s into %s (owners and modes kept, every file hashed; the two pinned candidate images verified in place, not copied)\n", stepLabArchive, labMount(), labArchiveTarget())
		fmt.Fprintf(w, "step %s: umount %s (never lazy or forced); the mount point must be the empty root 0700 directory on the data XFS\n", stepLabUnmount, labMount())
		loop := m5().LoopDevice
		if coldForm() != nil {
			loop = "the read-only loop device plan attached (bound in the manifest)"
		}
		fmt.Fprintf(w, "step %s: losetup -d %s only if its backing_file is %s; then no loop device backed by the image (losetup -j)\n", stepLabDetach, loop, m5().Image)
		fmt.Fprintf(w, "step %s: unlink %s (the planned inode); the data XFS free space must rise by %d bytes (less %d); the data XFS is never unmounted\n", stepLabImage, m5().Image, m5().ImageBytes, freedSlackBytes)
		fmt.Fprintf(w, "step %s: rmdir %s %s\n", stepLabDirs, m5().ImageDir, labMount())
	}
	for i, e := range Allowlist() {
		flags := []string{string(e.Origin), string(e.Mutation)}
		if e.Link {
			flags = append(flags, "enablement-link")
		}
		if e.Optional {
			flags = append(flags, "optional")
		}
		fmt.Fprintf(w, "step %s: %s -> %s [%s]\n", archiveStep(i), e.Source, e.Target, strings.Join(flags, ","))
	}
	if coldForm() != nil {
		fmt.Fprintf(w, "  %s: then sshd -t; sshd -T unchanged for every other account from 127.0.0.1 and 192.168.122.1; reload %s only if active/running, none if inactive/dead (it never ran on this boot), any other state refuses\n", archiveStep(0), SSHUnit)
		fmt.Fprintf(w, "  post-reset: before every sshd -t/-T (plan's check, %s before and after the move) %s is the root:root %04o directory, or, absent with %s loaded and inactive/dead, made so (mkdir as route-account and %s's RuntimeDirectory make it; journaled, recorded in m5.cold.run_sshd and the receipt's m5.run_sshd_recreated, left in place); any other form or unit state refuses\n", archiveStep(0), RunSSHD, runSSHDMode, SSHUnit, SSHUnit)
	} else {
		fmt.Fprintf(w, "  %s: then sshd -t; sshd -T unchanged for every other account from 127.0.0.1 and 192.168.122.1; reload %s only if active\n", archiveStep(0), SSHUnit)
	}
	fmt.Fprintf(w, "step 11-units-unloaded: systemctl daemon-reload; %s must be not-found\n", strings.Join(installUnits, " "))
	for _, a := range Accounts(cpAccount(0, 0)) {
		ids := fmt.Sprintf("uid %d gid %d", a.UID, a.GID)
		if a.Name == CPUser {
			ids = "uid and gid from the cp-prepare receipt (system IDs, bound in the manifest)"
		}
		fmt.Fprintf(w, "step 12-account-%s: userdel %s; groupdel %s if it remains (%s home %s shell %s; no files removed)\n", a.Name, a.Name, a.Name, ids, a.Home, a.Shell)
	}
	left := make([]string, 0, len(LeftInPlace)+1)
	for p, why := range LeftInPlace {
		left = append(left, p+" ("+why+")")
	}
	sort.Strings(left)
	left = append(left, "PostgreSQL itself", ObjectStoreUnit, "the release and candidate inputs "+strings.Join(in.Inputs, " "), "the kernel inputs")
	fmt.Fprintf(w, "left in place: %s\n", strings.Join(left, "; "))
	fmt.Fprintf(w, "state: %s\n", StateDir)
}

func routeShape(in *Installation) string {
	if in.SSHActive {
		return "ssh.service was active and reloaded (journal reload ssh.service; no /run/sshd created)"
	}
	if in.RunSSHDFound {
		return "ssh.service was inactive and /run/sshd already present (no journal directory /run/sshd; no reload)"
	}
	return "ssh.service was inactive (journal directory /run/sshd; no reload)"
}

func relayShape(in *Installation) string {
	if in.RelayProjectPercent == 0 {
		return "absent"
	}
	return fmt.Sprintf("%d (receipt and %s/node.json)", in.RelayProjectPercent, InputEtc)
}
