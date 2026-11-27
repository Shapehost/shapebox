package nodeteardown

import (
	"context"
	"io"

	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"github.com/ccycv/agents-cloud/internal/serviceinstall"
)

// HostFacts are the host observations the plan binds (§3.3 host).
type HostFacts struct {
	MachineIDHash string
	BootID        string
	Hostname      string
	MountID       string
}

// Environment is everything the planner observes. Production uses
// ProductionEnvironment; tests substitute a root prefix and fakes. Every
// absolute path the planner reads is resolved below Root with the safe
// openers.
type Environment struct {
	Root       string
	RootUID    uint32
	RootGID    uint32
	ServiceUID uint32
	ServiceGID uint32
	Facts      func(context.Context, serviceinstall.Plan) (HostFacts, error)
	Units      func(context.Context, string) (serviceinstall.ServiceState, error)
	// Lock takes the installer's DATA lock for the observation; nil in tests.
	Lock func(dataDir string) (io.Closer, error)
	// Mounts lists every mount point (absolute, in the planner's namespace).
	Mounts func() ([]string, error)
	// Drain is the installer's drain verifier for the workspace (T2).
	// It receives the decoded helper profile, its workspace resolved below Root.
	Drain func(context.Context, hostruntime.Profile) error
	// Inventory is the read-only reboot inventory reader (T2).
	Inventory func(context.Context, hostruntime.RecoveryInventoryRequest) (hostruntime.RecoveryGraph, error)
	// InventoryRequest is an optional operator-supplied, pinned request for
	// a workspace that has owners. Its SHA-256 is bound into the plan.
	InventoryRequest       *hostruntime.RecoveryInventoryRequest
	InventoryRequestSHA256 string
	// CgroupRoot is the helper unit's delegated cgroup; NetnsDir is /run/netns.
	CgroupRoot string
	NetnsDir   string
}

// Input is one planning request.
type Input struct {
	InstallPlan           serviceinstall.Plan
	InstallPlanFileSHA256 string
}
