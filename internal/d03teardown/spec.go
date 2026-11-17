// Package d03teardown is the one-run, exact-allowlisted installation teardown
// for the retained d03d network installation (service-split-3577d3e36f91) on
// lab02. It is bound to one host, one boot and one recovery helper identity.
// It never issues SQL, never removes the verified schema backup, never touches
// the failed report or the external witness, and never starts a service.
package d03teardown

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

const (
	Hostname     = "agents-cloud-m0-02"
	VMUUID       = "cb9d447f-5fc1-4e42-9358-4db0d7925d83"
	BootID       = "d7a1d856-0f6c-4926-9782-064907e41b68"
	RunID        = "service-split-3577d3e36f91"
	WitnessRunID = "d03ddde7a37f4c9e528131d0dde59bf1"

	ServiceName      = "agents-cloud"
	ServiceUID       = 61002
	ServiceGID       = 61002
	RuntimeUIDBase   = 200000
	RuntimeUIDCount  = 100
	ServiceHome      = "/nonexistent"
	ServiceShell     = "/usr/sbin/nologin"
	ArchiveID        = "d03d"
	ManifestVersion  = 1
	ReceiptVersion   = 1
	manifestName     = "manifest.json"
	lockName         = "lock"
	receiptName      = "complete.json"
	stepsDirName     = "steps"
	maxInventory     = 32768
	maxFileBytes     = 2 << 30
	maxPrivateJSON   = 8 << 20
	restoreTempName  = ".agents-cloud-helper.service.d03d-restore"
	anchorOwnerName  = "owner.json"
	anchorCreatingFx = ".creating"

	Stage    = "/opt/agents-cloud-lab/recovery-a0432516-20261117"
	StateDir = Stage + "/private/installation-teardown-d03d"

	UnitDir         = "/etc/systemd/system"
	WantsDir        = UnitDir + "/multi-user.target.wants"
	NodeUnit        = "agents-cloud-node.service"
	HelperUnit      = "agents-cloud-helper.service"
	NetworkUnit     = "agents-cloud-network.service"
	RecoveryCPUnit  = "ac-d03-recovery-cp-a0432516.service"
	ObjectStoreUnit = "agents-cloud-local-object-store.service"

	OriginalHelperUnitCopy = Stage + "/private/original-helper.service"
	ProposedHelperUnit     = Stage + "/private/proposed-helper.service"

	HelperPID        = 19789
	HelperStartTicks = 2000812
	HelperExe        = Stage + "/bin/node-agent"
	HelperConfig     = Stage + "/private/helper.json"
	HelperCgroup     = "/system.slice/agents-cloud-helper.service"
	HelperRuntimeDir = "/run/agents-cloud-helper"

	VMCTL                   = Stage + "/bin/vmctl"
	ControlPlaneExe         = Stage + "/bin/control-plane"
	FailedTerminalExe       = Stage + "/bin/failed-network-terminal"
	NetworkConfig           = "/etc/agents-cloud-services/network.json"
	ConfigRoot              = "/etc/agents-cloud-services"
	ReleaseRoot             = "/opt/agents-cloud-services"
	DataRoot                = "/var/lib/agents-cloud"
	NodeState               = DataRoot + "/service-agent"
	InstallJournal          = DataRoot + "/service-install"
	NetworkJournal          = DataRoot + "/service-network"
	ManagedRun              = DataRoot + "/runs/managed-" + RunID
	WorkDir                 = "/opt/agents-cloud-lab/" + RunID
	MountTarget             = "/var/lib/agents-cloud-node"
	ReportDir               = DataRoot + "/reports/" + RunID
	FailedReport            = ReportDir + "/result.json"
	BackupRoot              = "/opt/agents-cloud-lab/recovery-backup-f27a39b3-20261117"
	BackupDump              = BackupRoot + "/attempt-2/schema.dump"
	TypedReceipts           = Stage + "/private/final-typed-receipts-1/receipts.json"
	RetainedSchema          = "node_smoke_614ebe8acf34"
	ParentQuarantinedVMUUID = "7d884427-4524-4109-a73b-fc847229a72d"
)

// Hash pins recorded in the retained-d03 recovery reports. They are variables
// only so package tests can bind synthetic fixtures; nothing else assigns them.
var (
	NodeUnitSHA256           = "9db2e0807783be96573db85807dfe8cd4dfcde21f695b2eb3883e566517b7218"
	NetworkUnitSHA256        = "a242f3f3343e59e71e8a9be9fbf1a81b1995b54dd3215b09991d610d17c4b7ea"
	RecoveryHelperUnitSHA256 = "845caf6f041c5865d1875018e5b58eca51163a30c4f2b7c70d31acfaa4d93a1d"
	OriginalHelperUnitSHA256 = "27e54106279654e3558a2dbe5f75c8dee68ceb801d1b09b8b28487d606d3a2cb"
	HelperExeSHA256          = "3193d51cfb645ba2ce66cb07f900b6d3fb108e9f40fecae18ef811fdb35c691c"
	HelperConfigSHA256       = "2fd0d38255e1d7d24bb572a1a5d7ee74ba1a058e24a78a05da0946a53dc7030f"
	VMCTLSHA256              = "6afd6a7f1e61006a4e7d0132bb704836ce84a83ef83f64f50c727cefa6f51b0c"
	ControlPlaneSHA256       = "6a500c2cda797cb1804c2634d5d57ab1c28013cb8a65d07f200ec60d55d7cea0"
	FailedTerminalExeSHA256  = "1c9e9c26793dfca2529a1bc451d4d0634946d04d0593eec55413a994828a03b0"
	ReleaseSHA256            = "db7d114c610465525c597ca1a9a5f72e77ad095fa36d73bdfc07485ead180580"
	FailedReportSHA256       = "8a17711d05e584f9b3afd36340e6ab7ea3d2c7f64310fe2cdfce12f841f31d4a"
	BackupDumpSHA256         = "c3136301395ae547524c52a1a8bd51af064da6fe8c10bc79df13d5b0155eeb1e"
	TypedReceiptsSHA256      = "ce4c1483c4b2e0247a154db5f1b95f92efb1a9b66d0113ff9391180998fb7cdb"
)

// RecoveryTickets are the two redeemed 300-second certificate-recovery ticket
// files retained in node state; they are archived with NodeState.
var RecoveryTickets = []string{
	"recovery-ticket-1f451207fa1b24fc2be0b5260df8e83d.json",
	"recovery-ticket-98c3c00886bd32ea06e0d6142f578975.json",
}

// Anchors are the per-filesystem root-owned 0700 archive locations, the same
// pattern used by the e604 installation archive recovery.
var Anchors = []string{
	"/etc/.agents-cloud-recovery-" + ArchiveID,
	"/opt/.agents-cloud-recovery-" + ArchiveID,
	"/var/lib/.agents-cloud-recovery-" + ArchiveID,
	DataRoot + "/.recovery-" + ArchiveID,
}

type mutation string

const (
	exact            mutation = "exact"
	helperRestored   mutation = "helper_unit_restored"
	forwardingRolled mutation = "forwarding_rolled_back"
)

// EntrySpec is one fixed archive move. Nothing outside this list is moved.
type EntrySpec struct {
	Source   string   `json:"source"`
	Target   string   `json:"target"`
	Link     bool     `json:"link"`
	Optional bool     `json:"optional"`
	Runtime  bool     `json:"runtime_owners"`
	Mutation mutation `json:"mutation"`
}

func Allowlist() []EntrySpec {
	etc, opt, varlib, data := Anchors[0], Anchors[1], Anchors[2], Anchors[3]
	return []EntrySpec{
		{Source: WantsDir + "/" + NodeUnit, Target: etc + "/" + NodeUnit + ".enable-link", Link: true, Optional: true, Mutation: exact},
		{Source: WantsDir + "/" + HelperUnit, Target: etc + "/" + HelperUnit + ".enable-link", Link: true, Optional: true, Mutation: exact},
		{Source: UnitDir + "/" + NodeUnit, Target: etc + "/" + NodeUnit, Mutation: exact},
		{Source: UnitDir + "/" + HelperUnit, Target: etc + "/" + HelperUnit, Mutation: helperRestored},
		{Source: UnitDir + "/" + NetworkUnit, Target: etc + "/" + NetworkUnit, Mutation: exact},
		{Source: ConfigRoot, Target: etc + "/configuration", Mutation: exact},
		{Source: ReleaseRoot, Target: opt + "/installation", Mutation: exact},
		{Source: WorkDir, Target: opt + "/work", Mutation: exact},
		{Source: MountTarget, Target: varlib + "/node-mount-target", Optional: true, Mutation: exact},
		{Source: NodeState, Target: data + "/service-agent", Mutation: exact},
		{Source: InstallJournal, Target: data + "/service-install", Mutation: exact},
		{Source: NetworkJournal, Target: data + "/service-network", Mutation: forwardingRolled},
		{Source: ManagedRun, Target: data + "/managed-run", Runtime: true, Mutation: exact},
	}
}

// FixtureLinks are the only symlinks permitted inside an archived tree: the
// managed run's fixture root busybox applets observed on lab02 (root:root,
// literal relative target). Keys are relative to the managed-run entry.
var FixtureLinks = map[string]string{
	"tree/bin/mount": "busybox",
	"tree/bin/sh":    "busybox",
	"tree/bin/sleep": "busybox",
}

// fixtureLinkTarget reports the required target when child (relative to
// root) is an allowlisted fixture link inside the managed-run entry or its
// archive location.
func fixtureLinkTarget(root, child string) (string, bool) {
	if root != ManagedRun && root != Anchors[3]+"/managed-run" {
		return "", false
	}
	t, ok := FixtureLinks[child]
	return t, ok
}

// Preserved files are hashed at plan time and before every step and must stay
// byte-identical in place. Pinned entries also have fixed expected hashes.
var preservedTrees = []string{ReportDir, BackupRoot}

func pinnedFiles() map[string]string {
	return map[string]string{
		FailedReport:           FailedReportSHA256,
		BackupDump:             BackupDumpSHA256,
		TypedReceipts:          TypedReceiptsSHA256,
		OriginalHelperUnitCopy: OriginalHelperUnitSHA256,
		HelperConfig:           HelperConfigSHA256,
		HelperExe:              HelperExeSHA256,
		ControlPlaneExe:        ControlPlaneSHA256,
		FailedTerminalExe:      FailedTerminalExeSHA256,
		VMCTL:                  VMCTLSHA256,
		ProposedHelperUnit:     RecoveryHelperUnitSHA256,
	}
}

// Listings whose direct children must be unchanged except for the allowlisted
// sources leaving and the archive anchor arriving.
// /etc and /var/lib are excluded because account removal rewrites passwd files.
var preservedListings = []string{DataRoot, DataRoot + "/runs", "/opt/agents-cloud-lab", "/opt"}

// PrintAllowlist writes the exact static scope without touching the host.
func PrintAllowlist(w io.Writer) {
	fmt.Fprintf(w, "scope: one-run teardown of %s (witness run %s) on %s uuid %s boot %s\n", RunID, WitnessRunID, Hostname, VMUUID, BootID)
	fmt.Fprintf(w, "step helper-stop: systemctl stop %s bound to pid %d start_ticks %d exe %s sha256 %s unit sha256 %s\n", HelperUnit, HelperPID, HelperStartTicks, HelperExe, HelperExeSHA256, RecoveryHelperUnitSHA256)
	fmt.Fprintf(w, "step helper-unit-restore: %s/%s <- %s sha256 %s\n", UnitDir, HelperUnit, OriginalHelperUnitCopy, OriginalHelperUnitSHA256)
	fmt.Fprintf(w, "step forwarding-rollback: %s node network-recover --config %s (vmctl sha256 %s; boot %s only)\n", VMCTL, NetworkConfig, VMCTLSHA256, BootID)
	fmt.Fprintf(w, "step network-unit-stop: systemctl stop %s (unit sha256 %s, no ExecStop)\n", NetworkUnit, NetworkUnitSHA256)
	for i, e := range Allowlist() {
		flags := []string{string(e.Mutation)}
		if e.Link {
			flags = append(flags, "enablement-link")
		}
		if e.Optional {
			flags = append(flags, "optional")
		}
		if e.Runtime {
			flags = append(flags, "runtime-owners")
		}
		fmt.Fprintf(w, "step archive-%02d: %s -> %s [%s]\n", i, e.Source, e.Target, strings.Join(flags, ","))
	}
	fmt.Fprintf(w, "step units-unloaded: systemctl daemon-reload; %s %s %s must be not-found\n", NodeUnit, HelperUnit, NetworkUnit)
	fmt.Fprintf(w, "step account-remove: userdel %s; groupdel %s (uid/gid %d, home %s, shell %s; no files removed)\n", ServiceName, ServiceName, ServiceUID, ServiceHome, ServiceShell)
	links := make([]string, 0, len(FixtureLinks))
	for rel, target := range FixtureLinks {
		links = append(links, ManagedRun+"/"+rel+" -> "+target)
	}
	sort.Strings(links)
	fmt.Fprintf(w, "fixture symlinks (root:root, exact target; no others): %s\n", strings.Join(links, " "))
	fmt.Fprintf(w, "anchors: %s\n", strings.Join(Anchors, " "))
	fmt.Fprintf(w, "state: %s\n", StateDir)
	fmt.Fprintf(w, "retained: schema %s (no SQL issued), backup %s sha256 %s, report %s sha256 %s, typed receipts %s\n", RetainedSchema, BackupDump, BackupDumpSHA256, FailedReport, FailedReportSHA256, TypedReceipts)
}
