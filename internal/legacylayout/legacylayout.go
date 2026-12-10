// Package legacylayout is the frozen on-host layout of the agents-cloud lab
// installations that the historical teardown and purge tools were reviewed
// against: internal/m3teardown, internal/d03teardown, internal/m3purge,
// internal/m5purge and their cmd/lab-* commands.
//
// The product is being renamed to Shapebox (docs/design/rename-shapebox.md).
// Its rename release changes the live on-host names: units, paths, accounts
// and cgroups. The historical tools must keep meaning what they meant when
// they were reviewed, so they never take a name from a live product package:
// they spell their own names, equal to the values here (the package tests
// check both), and a guard test refuses any new product constant or variable
// in them.
//
// They still call product code (the serviceinstall forwarding and drain
// verifiers, the service-plan parser and its teardown layout), and that code
// embeds the live names. Check compares the names it depends on with this
// frozen layout; the historical real-host adapters call it and refuse to run
// when they differ, so a rename cannot point a historical tool at the new
// names without anyone noticing. A rename slice that changes one of them
// gives those verifiers a legacy variant or retires the historical mode that
// calls them; the historical binaries stay buildable at their pinned commits.
//
// The on-host rename (rename slice R8) changed every name below in the
// product and gave the pool host-link alias ("agents-cloud:<claim ID>" before,
// matched by the held-network verifiers and the staged-network release) one
// product source, hostruntime.HostLinkAliasPrefix, which ProductNames now
// compares. R8 gives the verifiers no legacy variant: the rename release is a
// fresh reinstall (owner answer Q3) and the lab installs these tools tore down
// are gone, so it retires the historical real-host mode instead. Check now
// fails, and the m3teardown and d03teardown real-host adapters refuse to run;
// their pinned binaries stay buildable at their pinned commits.
//
// No environment variable belongs to this layout: the historical tools read
// none outside their tests, and the units they bind set none.
//
// The helper's state tree (/var/lib/agents-cloud-helper) is not repeated
// here: m3teardown's TestM5ConsoleTailIsTheHelpersTree requires that only the
// console tail and m3teardown name it.
//
// The values are frozen: the layout digest pinned in the package tests fails
// on any change.
package legacylayout

// Lab host and control plane.
const (
	LabHostname         = "agents-cloud-m0-02"
	LabRoot             = "/opt/agents-cloud-lab"
	DataRoot            = "/var/lib/agents-cloud"
	ControlPlaneUnit    = "agents-cloud-control-plane.service"
	ControlPlaneAccount = "agents-cloud-cp"
	ControlPlaneConfig  = "/etc/agents-cloud"
	ControlPlaneInstall = "/opt/agents-cloud"
	ObjectStoreUnit     = "agents-cloud-local-object-store.service"
)

// Node service installation (vmctl node service-apply, internal/serviceinstall).
const (
	ServiceConfigRoot    = "/etc/agents-cloud-services"
	ServiceReleaseRoot   = "/opt/agents-cloud-services"
	ServiceReleaseDirs   = ServiceReleaseRoot + "/releases"
	ServiceNetworkConfig = ServiceConfigRoot + "/network.json"
	ServiceHelperConfig  = ServiceConfigRoot + "/helper.json"
	UnitDir              = "/etc/systemd/system"
	WantsDir             = UnitDir + "/multi-user.target.wants"
	NodeUnit             = "agents-cloud-node.service"
	HelperUnit           = "agents-cloud-helper.service"
	NetworkUnit          = "agents-cloud-network.service"
	NodeMountTarget      = "/var/lib/agents-cloud-node"
	NodeCredentialsDir   = "/run/credentials/" + NodeUnit
	HelperRuntimeDir     = "/run/agents-cloud-helper"

	// RuntimeAccount is the pre-provisioned nologin account of the node
	// service and the helper sockets; its UID and GID are both RuntimeUID.
	RuntimeAccount = "agents-cloud"
	RuntimeUID     = 61002
)

// Cgroups: the helper's delegated root, the two service cgroups, and the
// pre-service roots the forwarding drain verifier still walks.
const (
	HelperCgroupRoot    = "/sys/fs/cgroup/system.slice/" + HelperUnit
	NodeCgroup          = "/system.slice/" + NodeUnit
	HelperCgroup        = "/system.slice/" + HelperUnit
	M0Cgroup            = "/sys/fs/cgroup/agents-cloud-m0"
	HelperSmokeCgroup   = "/sys/fs/cgroup/agents-cloud-helper-smoke"
	HelperPersistCgroup = "/sys/fs/cgroup/agents-cloud-helper-persistent"
)

// CgroupRoots are the runtime cgroup roots the forwarding drain verifier
// walks, in its order.
func CgroupRoots() []string {
	return []string{HelperCgroupRoot, M0Cgroup, HelperSmokeCgroup, HelperPersistCgroup}
}

// HostLinkAliasPrefix starts the alias the pre-rename product set on every
// pool veth host end ("agents-cloud:<claim ID>"). It is outside the layout
// digest, which predates it; TestHostLinkAliasFrozen pins it.
const HostLinkAliasPrefix = "agents-cloud:"
