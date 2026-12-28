package nodeteardown

import (
	"context"
	"io"
	"os"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// HostFacts are the host observations the plan binds (§3.3 host). The DATA
// filesystem UUID is not a fact: the planner and the applier read it on
// their own DATA descriptor (Environment.FilesystemUUID).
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
	// FilesystemUUID reads the superblock UUID of the filesystem holding
	// the open descriptor fd: the DATA directory descriptor whose fstat
	// gave the device and inode compared with it. With the inode it
	// identifies DATA across a reboot, when the mount ID and the device
	// number can change (installer.CompareDataIdentity, INS-43).
	FilesystemUUID func(fd int) (string, error)
	Units          func(context.Context, string) (serviceinstall.ServiceState, error)
	// Lock takes the installer's DATA lock for the observation; nil in tests.
	Lock func(dataDir string) (io.Closer, error)
	// Mounts lists every mount point (absolute, in the planner's namespace).
	Mounts func() ([]string, error)
	// Drain is the installer's drain verifier for the workspace (T2).
	// It receives the decoded helper profile, its workspace resolved below Root.
	Drain func(context.Context, hostruntime.Profile) error
	// Inventory is the read-only reboot inventory reader (T2).
	Inventory func(context.Context, hostruntime.RecoveryInventoryRequest) (hostruntime.RecoveryGraph, error)
	// heldData is borrowed from Build or Apply for the duration of the
	// inventory walk, never reopened to replace the installer lock.
	heldData *os.File
	// For the final inventory comparison, also retain a private duplicate
	// so replacement by another exclusive opener cannot pass as continuity.
	comparisonPin *os.File
	// InventoryRequest is an optional operator-supplied, pinned request for
	// a workspace that has owners. Its SHA-256 is bound into the plan.
	InventoryRequest       *hostruntime.RecoveryInventoryRequest
	InventoryRequestSHA256 string
	// CgroupRoot is the helper unit's delegated cgroup; NetnsDir is /run/netns.
	CgroupRoot string
	NetnsDir   string

	// Apply seams (T3). Systemctl is the only systemd mutation (stop,
	// reset-failed, daemon-reload); RecoverForwarding is the product's
	// same-boot forwarding rollback using the caller's locked configuration
	// directory. The callback must leave it open and locked. Fault is a test-only crash injector:
	// a non-nil error at a named point aborts Apply as a crash would.
	Systemctl         func(ctx context.Context, action string, units ...string) error
	RecoverForwarding func(ctx context.Context, config *os.File) error
	Fault             func(point string) error

	// renumber is a test-only stat seam: it maps the DATA directory's live
	// st_dev as the host check observes it (a device renumbered at a
	// reboot). nil in production.
	renumber func(dev uint64) uint64
}

// Input is one planning request.
type Input struct {
	InstallPlan           serviceinstall.Plan
	InstallPlanFileSHA256 string
	// Decision is the optional reviewed CP decision record (§3.6 b) and the
	// SHA-256 of its file. Without it the plan's CP binding is "unbound" and
	// Apply refuses.
	Decision       *Decision
	DecisionSHA256 string
	// ownJournal is set by Apply when it re-derives the plan after a crash
	// that left only its own, still-uncommitted journal (<sha>.creating).
	ownJournal string
}

// ApplyInput is one teardown-apply request: the reviewed plan file's bytes,
// the SHA-256 the operator typed, the hostname confirmation, and the inputs
// the plan was built from (so Apply can re-derive it).
type ApplyInput struct {
	Input
	PlanBytes  []byte
	PlanSHA256 string
	Confirm    string
	// Check runs every identity check under the lock and stops before the
	// teardown journal is created (teardown-apply --check).
	Check bool
}

// ApplyResult is what Apply reports.
type ApplyResult struct {
	Status      string
	ReceiptPath string
	Receipt     *Receipt
}
