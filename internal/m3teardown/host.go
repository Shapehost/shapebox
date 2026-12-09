package m3teardown

import (
	"context"
	"encoding/json"
	"io"

	"github.com/shapehost/shapebox/internal/idleexit"
)

type HostIdentity struct {
	Hostname    string `json:"hostname"`
	ProductUUID string `json:"product_uuid"`
	BootID      string `json:"boot_id"`
}

type UnitState struct {
	LoadState        string `json:"load_state"`
	ActiveState      string `json:"active_state"`
	SubState         string `json:"sub_state"`
	MainPID          int    `json:"main_pid"`
	FragmentPath     string `json:"fragment_path"`
	DropInPaths      string `json:"drop_in_paths"`
	UnitFileState    string `json:"unit_file_state"`
	ExecStop         string `json:"exec_stop"`
	NeedDaemonReload string `json:"need_daemon_reload"`
	// Coupled lists "Property:unit" reverse dependencies that a stop of this
	// unit would propagate to or that could re-activate it.
	Coupled []string `json:"coupled,omitempty"`
}

type Process struct {
	PID        int      `json:"pid"`
	PPID       int      `json:"ppid"`
	UIDs       []uint32 `json:"uids"`
	GIDs       []uint32 `json:"gids"`
	StartTicks uint64   `json:"start_ticks"`
	Exe        string   `json:"exe"`
	Cmdline    []string `json:"cmdline"`
	Cgroup     string   `json:"cgroup"`
}

type FirewallState struct {
	NftablesLines int `json:"nftables_lines"`
	IPv4Rules     int `json:"iptables_rules"`
	IPv6Rules     int `json:"ip6tables_rules"`
}

type PasswdEntry struct {
	Name  string `json:"name"`
	UID   uint32 `json:"uid"`
	GID   uint32 `json:"gid"`
	Gecos string `json:"gecos"`
	Home  string `json:"home"`
	Shell string `json:"shell"`
}

type GroupEntry struct {
	Name    string   `json:"name"`
	GID     uint32   `json:"gid"`
	Members []string `json:"members"`
}

// AccountState is derived from full NSS enumeration of one account, so
// numeric conflicts, supplementary memberships and other users with the
// primary group are visible.
type AccountState struct {
	User              *PasswdEntry `json:"user"`
	Group             *GroupEntry  `json:"group"`
	UIDNames          []string     `json:"uid_names"`
	GIDNames          []string     `json:"gid_names"`
	PrimaryGroupUsers []string     `json:"primary_group_users"`
	MemberOf          []string     `json:"member_of"`
	SubIDs            []string     `json:"subordinate_ids"`
}

func (a AccountState) absent() bool {
	return a.User == nil && a.Group == nil && len(a.UIDNames) == 0 && len(a.GIDNames) == 0 && len(a.PrimaryGroupUsers) == 0 && len(a.MemberOf) == 0 && len(a.SubIDs) == 0
}

// DatabaseCatalog is read from the maintenance database as postgres.
type DatabaseCatalog struct {
	DatabaseExists bool     `json:"database_exists"`
	RoleExists     bool     `json:"role_exists"`
	DatabaseOwner  string   `json:"database_owner"`
	RoleLogin      bool     `json:"role_login"`
	RolePrivileged bool     `json:"role_privileged"`
	RoleDatabases  []string `json:"role_owned_databases"`
	RoleMembership []string `json:"role_memberships"`
	Connections    int      `json:"connections"`
}

// NodeRow is one row of the control-plane nodes table.
type NodeRow struct {
	ID      string `json:"id"`
	Pool    string `json:"pool"`
	State   string `json:"state"`
	Revoked bool   `json:"revoked"`
}

// ControlPlaneState is one read-only REPEATABLE READ snapshot of the
// installation's control-plane database.
type ControlPlaneState struct {
	Nodes                    []NodeRow `json:"nodes"`
	Machines                 int       `json:"machines"`
	MachinesNotDeleted       int       `json:"machines_not_deleted"`
	MachineHolds             int       `json:"machine_reservations_unreleased"`
	CheckpointHolds          int       `json:"checkpoint_reservations_unreleased"`
	CheckpointsOpen          int       `json:"checkpoints_open"`
	SnapshotHolds            int       `json:"snapshot_reservations_unreleased"`
	PublicationHolds         int       `json:"publication_reservations_unreleased"`
	TransferReferences       int       `json:"transfer_references_unreleased"`
	PublicTables             int       `json:"public_tables"`
	SchemaMigrationsComplete bool      `json:"schema_present"`
}

// Host is every non-filesystem observation or action the teardown performs.
// Implementations must keep each action bound to the exact named unit,
// account or database.
type Host interface {
	Identity(context.Context) (HostIdentity, error)
	Unit(context.Context, string) (UnitState, error)
	// Systemctl accepts only stop/reset-failed of the four installation
	// units, reload of ssh.service and daemon-reload.
	Systemctl(ctx context.Context, action, unit string) error
	RunningServices(context.Context) ([]string, error)
	// ServiceExit observes an unrelated service that was running at plan and
	// is not running at finish (idleexit.Verdict decides on it).
	ServiceExit(ctx context.Context, service string) (idleexit.Observation, error)
	Self() int
	Processes() ([]Process, error)
	ExeSHA256(pid int) (string, error)
	// CgroupResidue reports whether the cgroup exists and whether it or any
	// descendant cgroup remains (populated or child directories).
	CgroupResidue(cgroup string) (exists bool, residue bool, err error)
	Netns() ([]string, error)
	Mounts() ([]string, error)
	Firewall(context.Context) (FirewallState, error)
	// Listening reports whether any TCP socket listens on the port.
	Listening(port int) (bool, error)
	ForwardingPrepared(context.Context) error
	ForwardingRolledBack(context.Context) (json.RawMessage, error)
	ObserveForwarding(context.Context) (json.RawMessage, error)
	RuntimeDrained(context.Context) error
	WorkspaceDrained(context.Context) error
	// NetworkRecover executes vmctl network-recover with the fixed installed
	// config and returns stdout. exe is the pinned installed VMCTL or the
	// selected binding's staged StagedVMCTL (verified by the caller); any
	// other path refuses.
	NetworkRecover(ctx context.Context, exe string) ([]byte, error)
	// Account observes one of the three fixed accounts (fixedAccount); the
	// control-plane account's IDs are the receipt-bound ones.
	Account(ctx context.Context, spec AccountSpec) (AccountState, error)
	// PasswdNames lists every account name (for the sshd comparison).
	PasswdNames(context.Context) ([]string, error)
	// RemoveAccount accepts only "user" (userdel) or "group" (groupdel) of
	// one of the three fixed accounts.
	RemoveAccount(ctx context.Context, kind, name string) error
	SSHDTest(context.Context) error
	// SSHDEffective returns sorted `sshd -T` lines for a user and peer address.
	SSHDEffective(ctx context.Context, user, addr string) ([]string, error)
	Catalog(context.Context) (DatabaseCatalog, error)
	ControlPlane(context.Context) (ControlPlaneState, error)
	// DumpDatabase streams a custom-format pg_dump of the fixed database.
	DumpDatabase(ctx context.Context, w io.Writer) error
	// DumpList returns `pg_restore --list` of a dump file.
	DumpList(ctx context.Context, path string) ([]byte, error)
	// DropDatabase accepts only "database" or "role" for the fixed names.
	DropDatabase(ctx context.Context, kind string) error
}
