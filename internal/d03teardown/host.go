package d03teardown

import (
	"context"
	"encoding/json"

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
	Restart          string `json:"restart"`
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
	Home  string `json:"home"`
	Shell string `json:"shell"`
}
type GroupEntry struct {
	Name    string   `json:"name"`
	GID     uint32   `json:"gid"`
	Members []string `json:"members"`
}

// AccountState is derived from full NSS enumeration, so numeric conflicts and
// other users with the service primary group are visible.
type AccountState struct {
	User              *PasswdEntry `json:"user"`
	Group             *GroupEntry  `json:"group"`
	UIDNames          []string     `json:"uid_names"`
	GIDNames          []string     `json:"gid_names"`
	PrimaryGroupUsers []string     `json:"primary_group_users"`
}

func (a AccountState) absent() bool {
	return a.User == nil && a.Group == nil && len(a.UIDNames) == 0 && len(a.GIDNames) == 0 && len(a.PrimaryGroupUsers) == 0
}

// Host is every non-filesystem observation or action the teardown performs.
// Implementations must keep each action bound to the exact named unit/account.
type Host interface {
	Identity(context.Context) (HostIdentity, error)
	Unit(context.Context, string) (UnitState, error)
	// Systemctl accepts only stop/reset-failed of fixed units and daemon-reload.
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
	ForwardingPrepared(context.Context) error
	ForwardingRolledBack(context.Context) (json.RawMessage, error)
	ObserveForwarding(context.Context) (json.RawMessage, error)
	RuntimeDrained(context.Context) error
	// WorkspaceDrained is the read-only workspace/checkpoint-history half of
	// the drain verifier; plan runs it before anything is stopped.
	WorkspaceDrained(context.Context) error
	// NetworkRecover executes the pinned vmctl network-recover with the fixed
	// installed config and returns stdout.
	NetworkRecover(context.Context) ([]byte, error)
	Account(context.Context) (AccountState, error)
	// RemoveAccount accepts only "user" (userdel) or "group" (groupdel).
	RemoveAccount(ctx context.Context, kind string) error
}
