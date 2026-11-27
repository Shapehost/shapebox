// Package createkill is the lab-only LW4 create-family kill payload
// (docs/runbooks/lw4-create-family-kills.md, gaps G1 and G2).
//
// Trigger watches one create operation for one kill point of the LNX-01 step
// map, freezes the helper's supervisor cgroup, takes the record set, and
// SIGKILLs the target unit's main process through a pidfd only when every
// durable record of the operation is complete (never the zero-length LNX-19
// window) and the create is not between its network namespace and its
// prepared ownership record (the LNX-18 window). Any failed check thaws and
// reports a miss without a signal. It signals at most once per invocation.
//
// Absence is the read-only after-recovery check: every resource class of one
// operation is either fully created and adopted, or fully gone.
//
// Every host path is built with hostpath.Join from validated 32-hex ids and
// opened without following links below a single root (RESOLVE_BENEATH and
// RESOLVE_NO_SYMLINKS), so tests run against a synthetic tree.
package createkill

import (
	"errors"
	"path/filepath"

	"github.com/ccycv/agents-cloud/internal/hostpath"
	"github.com/ccycv/agents-cloud/internal/hostruntime"
)

// Unit names and the helper's delegated cgroup (internal/hostruntime/cgroup.go:3).
const (
	HelperUnit = "agents-cloud-helper.service"
	NodeUnit   = "agents-cloud-node.service"
)

// Names are the absolute host names of one create (runbook §B). The
// paths are logical: Host resolves them below its root.
type Names struct {
	Operation, Owner string

	Route        string // $WS/fleet/<OP>.json
	OwnerDir     string // $WS/fleet/<OWN>
	JournalDir   string // $WS/fleet/<OWN>/persistent
	Intent       string
	Started      string
	Stopped      string
	DisksDir     string // $WS/fleet/<OWN>/persistent-disks/<OP>
	JailDir      string // …/jails/firecracker/<OP>/root
	OwnershipDir string
	Prepared     string
	Launched     string
	Receipt      string
	ClaimDir     string            // $WS/persistent-network
	Claims       map[string]string // suffix -> path
	Netns        string            // /run/netns/ac-persistent-<OP>
	NetnsName    string
	HostVeth     string // /sys/class/net/acpo<OP[:10]>
	VethName     string
	InnerVeth    string // acpi<OP[:10]>
	Table        string // acpn_<OP[:12]>
	Cgroup       string // $H/persistent/<OP>
	Supervisor   string // $H/supervisor
}

// ClaimSuffixes are the network claim records in their lifecycle order
// (internal/hostruntime/network_pool_linux.go:314).
var ClaimSuffixes = []string{".intent.json", ".staged.json", ".activation-intent.json", ".active.json", ".released.json"}

var errNames = errors.New("invalid create identity")

// NewNames validates the ids and the workspace and builds every name. owner
// may be empty before the route is read; owner-relative names are then empty.
func NewNames(workspace, cgroupRoot, operation, owner string) (Names, error) {
	if hostpath.ID(operation) != nil || owner != "" && hostpath.ID(owner) != nil {
		return Names{}, errNames
	}
	if !filepath.IsAbs(workspace) || filepath.Clean(workspace) != workspace || workspace == "/" {
		return Names{}, errNames
	}
	if cgroupRoot == "" {
		cgroupRoot = hostruntime.DelegatedCgroupRoot
	}
	if !filepath.IsAbs(cgroupRoot) || filepath.Clean(cgroupRoot) != cgroupRoot || cgroupRoot == "/" {
		return Names{}, errNames
	}
	n := Names{Operation: operation, Owner: owner, Claims: map[string]string{},
		NetnsName: "ac-persistent-" + operation, VethName: "acpo" + operation[:10],
		InnerVeth: "acpi" + operation[:10], Table: "acpn_" + operation[:12]}
	var e error
	j := func(root string, c ...string) string {
		if e != nil {
			return ""
		}
		var p string
		p, e = hostpath.Join(root, c...)
		return p
	}
	n.Route = j(workspace, "fleet", operation+".json")
	n.ClaimDir = j(workspace, "persistent-network")
	for _, s := range ClaimSuffixes {
		n.Claims[s] = j(workspace, "persistent-network", operation+s)
	}
	n.Netns = j("/run/netns", n.NetnsName)
	n.HostVeth = j("/sys/class/net", n.VethName)
	n.Cgroup = j(cgroupRoot, "persistent", operation)
	n.Supervisor = j(cgroupRoot, "supervisor")
	if owner != "" {
		n.OwnerDir = j(workspace, "fleet", owner)
		n.JournalDir = j(workspace, "fleet", owner, "persistent")
		n.Intent = j(workspace, "fleet", owner, "persistent", operation+".intent.json")
		n.Started = j(workspace, "fleet", owner, "persistent", operation+".started.json")
		n.Stopped = j(workspace, "fleet", owner, "persistent", operation+".stopped.json")
		n.DisksDir = j(workspace, "fleet", owner, "persistent-disks", operation)
		n.JailDir = j(workspace, "fleet", owner, "persistent-disks", operation, "jails", "firecracker", operation, "root")
		n.OwnershipDir = j(workspace, "fleet", owner, "persistent-ownership")
		n.Prepared = j(workspace, "fleet", owner, "persistent-ownership", operation+".prepared.json")
		n.Launched = j(workspace, "fleet", owner, "persistent-ownership", operation+".launched.json")
		n.Receipt = j(workspace, "fleet", owner, "persistent-ownership", operation+".receipt.json")
	}
	if e != nil {
		return Names{}, errNames
	}
	return n, nil
}

// InboxNames are the node command inbox records of one command
// (internal/nodeclient/commands.go:29).
func InboxNames(state, command string) (cmd, receipt string, err error) {
	if hostpath.ID(command) != nil || !filepath.IsAbs(state) || filepath.Clean(state) != state || state == "/" {
		return "", "", errNames
	}
	if cmd, err = hostpath.Join(state, "command-inbox", command+".command.json"); err != nil {
		return "", "", errNames
	}
	if receipt, err = hostpath.Join(state, "command-inbox", command+".receipt.json"); err != nil {
		return "", "", errNames
	}
	return cmd, receipt, nil
}

// InboxDir is the node command inbox directory.
func InboxDir(state string) (string, error) {
	if !filepath.IsAbs(state) || filepath.Clean(state) != state || state == "/" {
		return "", errNames
	}
	return hostpath.Join(state, "command-inbox")
}
