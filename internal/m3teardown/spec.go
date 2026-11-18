// Package m3teardown is the one-run, exact-allowlisted teardown of the
// persistent M3 installation on lab02 (execution-order step 4). It is bound
// to one host, one boot, one install journal (scripts/lab/m3_lab02_install.py
// 6754ca3c…), one control-plane database and one reserved node identity.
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
	"sort"
	"strings"
)

const (
	Hostname = "agents-cloud-m0-02"
	VMUUID   = "cb9d447f-5fc1-4e42-9358-4db0d7925d83"
	// BootID is the boot on which the installation ran service-apply. The
	// forwarding journal is per boot, so any other boot is refused.
	BootID = "d7a1d856-0f6c-4926-9782-064907e41b68"

	ReservedNodeID = "a29b9f4691c8a799a6e3359ac8bf3351"
	NodePool       = "lab"
	DatabaseName   = "ac_m3_fc288b41952c"
	DatabaseRole   = "ac_m3_1bb86ccdff71"

	ArchiveID       = "m3-20261118"
	ManifestVersion = 1
	ReceiptVersion  = 1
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

	// Stage is created by the operator (root 0700) before plan. It holds the
	// staged binary directory, the optional revocation decision and the
	// teardown state (manifest, step journal, database dump, receipt).
	Stage    = "/opt/agents-cloud-lab/m3-teardown-20261118"
	StateDir = Stage + "/state"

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

	// Paths created by scripts/lab/m3_lab02_install.py.
	InstallState    = "/var/lib/agents-cloud-m3"
	InstallJournal  = InstallState + "/journal.jsonl"
	CPEtc           = "/etc/agents-cloud"
	CPPriv          = CPEtc + "/private"
	CPConfig        = CPEtc + "/control-plane.json"
	CPOpt           = "/opt/agents-cloud"
	ControlPlaneExe = CPOpt + "/bin/control-plane"
	VMCTL           = CPOpt + "/bin/vmctl"
	CADir           = "/var/lib/agents-cloud-m3-ca"
	ForwardHome     = "/var/lib/agents-cloud-m3-forward"
	SSHDFragment    = "/etc/ssh/sshd_config.d/40-agents-cloud-m3-forward.conf"
	RunSSHD         = "/run/sshd"
	InputEtc        = "/etc/agents-cloud-input"
	InputOpt        = "/opt/agents-cloud-input"
	DataRoot        = "/var/lib/agents-cloud"
	RuntimeRoot     = DataRoot + "/m3-desktop-runtime"
	ToolDir         = "/opt/agents-cloud-lab/m3-install-6754ca3c-20261118"

	// Paths created by the product installer (vmctl node service-apply).
	ConfigRoot       = "/etc/agents-cloud-services"
	ReleaseRoot      = "/opt/agents-cloud-services"
	NodeState        = DataRoot + "/service-agent"
	ServiceJournal   = DataRoot + "/service-install"
	NetworkJournal   = DataRoot + "/service-network"
	MountTarget      = "/var/lib/agents-cloud-node"
	NetworkConfig    = ConfigRoot + "/network.json"
	HelperConfig     = ConfigRoot + "/helper.json"
	HelperRuntimeDir = "/run/agents-cloud-helper"
	NodeCredentials  = "/run/credentials/" + NodeUnit

	// Accounts (observed in the 18 November installation report).
	ForwardUser  = "ac-m3-forward"
	ForwardUID   = 999
	ForwardGID   = 988
	CPUser       = "agents-cloud-cp"
	CPUID        = 987
	CPGID        = 987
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

// Hash pins. Full values come from the reviewed tool, the signed release
// manifest and the deterministic sshd fragment; the install journal and
// receipts were recorded only as 8-hex prefixes in the installation report,
// so plan checks the prefix and records the full value in the manifest.
// They are variables only so package tests can bind synthetic fixtures.
var (
	ToolSHA256          = "6754ca3cc0ed28b6c84eaf74c20def98e391bc01fa99bf77a64e3a9ec8ed00a4"
	ToolTestSHA256      = "3b5c99ea7b6bc35d6b022801133e44d81419a0d63e81a668f43a00f54e600966"
	CPUnitSHA256        = "6178afe76a9017ea54b966648e57d1e02f9507173e3bfa128251def59ae8f696"
	ControlPlaneSHA256  = "186efc53ebe7c140005cffb303e5535d1c6071d0532331b69809304d8e58feb6"
	VMCTLSHA256         = "47ea4c99bc67740045583b36212be0552556f185c6e28a94b84c54ae11571b79"
	NodeAgentSHA256     = "5a629e1deb65bfcf576a72bfaa056386b4821c01e73a22edbdb2b085572a6318"
	FirecrackerSHA256   = "9b15fcdc63f95262c40c9eacfb510fca4353b567dd7624086f759982158efa61"
	JailerSHA256        = "86314fcb7754e21ab7c05704188985932c3688b2fe27976b1de4434373d8fc33"
	FragmentSHA256      = "2fd3c295f3f65daff874322d555e3f934b86f8e6a1aa2e40dc7c5ed452abf753"
	JournalPrefix       = "9453a695"
	ServicePlanPrefix   = "c9f6710b"
	AuthorizedKeyPrefix = "297bfb6a"
	ReceiptPrefixes     = map[string]string{
		"route-account": "12048bc9",
		"cp-prepare":    "25c39b6e",
		"cp-start":      "2e6064c6",
		"node-prepare":  "38d86803",
	}
)

const (
	FirecrackerName = "firecracker-v1.16.0-x86_64"
	JailerName      = "jailer-v1.16.0-x86_64"
)

// FragmentText is the exact sshd fragment that route-account writes.
const FragmentText = "# agents-cloud M3 lab02 forwarding account: local forward to the CP origin only.\n" +
	"Match User ac-m3-forward\n" +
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

// Anchors are the per-filesystem root-owned 0700 archive locations (the e604
// and d03d pattern) with this teardown's own suffix.
var Anchors = []string{
	"/etc/.agents-cloud-recovery-" + ArchiveID,
	"/opt/.agents-cloud-recovery-" + ArchiveID,
	"/var/lib/.agents-cloud-recovery-" + ArchiveID,
	DataRoot + "/.recovery-" + ArchiveID,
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

func Accounts() []AccountSpec {
	return []AccountSpec{
		{ForwardUser, ForwardUID, ForwardGID, "", ForwardHome, NoLogin},
		{CPUser, CPUID, CPGID, CPGecos, NoHome, NoLogin},
		{NodeUser, NodeUID, NodeGID, "", NoHome, NoLogin},
	}
}

// Units the teardown stops, in order, then archives.
var installUnits = []string{NodeUnit, HelperUnit, NetworkUnit, CPUnit}

// Listings whose direct children must be unchanged except for the
// allowlisted sources leaving and the anchors arriving. /etc is excluded
// because account removal rewrites the passwd files.
var preservedListings = []string{"/opt", "/opt/agents-cloud-lab", "/var/lib", DataRoot, UnitDir, WantsDir, "/etc/ssh/sshd_config.d"}

// LeftInPlace are host changes the install tool recorded that the teardown
// deliberately does not reverse, with the reason.
var LeftInPlace = map[string]string{
	RunSSHD: "tmpfs privilege-separation directory adopted by ssh.service (RuntimeDirectory)",
}

// PrintAllowlist writes the exact static scope without touching the host.
func PrintAllowlist(w io.Writer) {
	fmt.Fprintf(w, "scope: one-run teardown of the persistent M3 installation on %s uuid %s boot %s\n", Hostname, VMUUID, BootID)
	fmt.Fprintf(w, "binding: install journal %s (57 lines, sha256 %s…), install tool %s sha256 %s, node %s pool %s\n", InstallJournal, JournalPrefix, ToolDir, ToolSHA256, ReservedNodeID, NodePool)
	fmt.Fprintf(w, "precondition: database %s (role %s) read-only snapshot: no undeleted machine, zero unreleased machine/checkpoint/snapshot/publication/transfer holds, no open checkpoint, exactly node %s\n", DatabaseName, DatabaseRole, ReservedNodeID)
	fmt.Fprintf(w, "precondition: node revoked (--revocation revoked), or --revocation not-reached with a reviewed decision record under %s\n", Stage)
	fmt.Fprintf(w, "step 01-node-stop: systemctl stop %s (exe %s/releases/%s/node-agent)\n", NodeUnit, ReleaseRoot, NodeAgentSHA256)
	fmt.Fprintf(w, "step 02-helper-stop: systemctl stop %s\n", HelperUnit)
	fmt.Fprintf(w, "step 03-forwarding-rollback: %s node network-recover --config %s (vmctl sha256 %s; boot %s only)\n", VMCTL, NetworkConfig, VMCTLSHA256, BootID)
	fmt.Fprintf(w, "step 04-network-unit-stop: systemctl stop %s (no ExecStop)\n", NetworkUnit)
	fmt.Fprintf(w, "step 05-cp-stop: systemctl stop %s (exe %s sha256 %s); 127.0.0.1:%d must stop listening\n", CPUnit, ControlPlaneExe, ControlPlaneSHA256, CPPort)
	fmt.Fprintf(w, "step 06-paths-settled: read-only database snapshot must still equal the plan; every allowlisted tree re-inventoried; node state and runtime workspace recorded as settled, all others must equal the plan\n")
	fmt.Fprintf(w, "step 07-database-dump: pg_dump --format=custom %s -> %s/%s (root 0400, pg_restore --list verified)\n", DatabaseName, StateDir, dumpName)
	fmt.Fprintf(w, "step 08-database: keep (default) | drop: DROP DATABASE %q; DROP ROLE %q only after 07 and only when the reviewed plan says drop\n", DatabaseName, DatabaseRole)
	fmt.Fprintf(w, "step 09-anchors: %s\n", strings.Join(Anchors, " "))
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
	fmt.Fprintf(w, "  %s: then sshd -t; sshd -T unchanged for every other account from 127.0.0.1 and 192.168.122.1; reload %s only if active\n", archiveStep(0), SSHUnit)
	fmt.Fprintf(w, "step 11-units-unloaded: systemctl daemon-reload; %s must be not-found\n", strings.Join(installUnits, " "))
	for _, a := range Accounts() {
		fmt.Fprintf(w, "step 12-account-%s: userdel %s; groupdel %s if it remains (uid %d gid %d home %s shell %s; no files removed)\n", a.Name, a.Name, a.Name, a.UID, a.GID, a.Home, a.Shell)
	}
	left := make([]string, 0, len(LeftInPlace))
	for p, why := range LeftInPlace {
		left = append(left, p+" ("+why+")")
	}
	sort.Strings(left)
	fmt.Fprintf(w, "left in place: %s; PostgreSQL itself, %s, the release, candidate and kernel inputs\n", strings.Join(left, "; "), ObjectStoreUnit)
	fmt.Fprintf(w, "state: %s\n", StateDir)
}
