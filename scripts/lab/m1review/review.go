// Package m1review checks sanitized R2 and R4 observer data offline. It has no
// collector, service control, command execution or credential readers.
package m1review

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/servicecredentials"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/scripts/lab/internal/recoveryreview"
)

// Approval is retained separately from the observed guest and sealed plan.
type Approval struct {
	Format             int
	PlanSHA256, NodeID string
}

type Unit struct {
	Name, SHA256 string
	NoDropIns    bool
}

type Target struct {
	MachineIDHash, BootID, FilesystemUUID, MountID        string
	DataDevice, DataInode                                 uint64
	Node, Helper                                          Unit
	NodeID, Binary, AgentSHA256, NodeConfig, HelperConfig string
	HostState, BoundState                                 string
}

type Marker struct {
	Path, NodeID   string
	Regular        bool
	UID, GID, Mode uint32
	Device, Inode  uint64
}

// Complete requires a successful read and every required field present and
// parsed, including zero-valued PIDs and counters. Times are boot-relative.
type Sample struct {
	Complete                   bool
	At                         time.Duration
	Active, Sub                string
	MainPID, ExecPID, Restarts int
}

type Journal struct {
	Complete                                                                 bool
	Revoked, Exits, Exit77, Heartbeats, Failures, RestartCounter, StartLimit int
}

type Exit struct {
	Sample
	Code, Status int
	Result       string
	// Settle includes every read, including the final one. Never pass the
	// legacy observer's truncated list of displayed changes here.
	Settle  []Sample
	Journal Journal
	Marker  Marker
}

// RecoveryObservation records the three directories on the same XFS mount
// as DATA. The collector must check the paths, ownership, modes and mount
// identity at each read without opening registry or workspace contents.
type RecoveryObservation struct {
	Pins           recoveryreview.Pins
	WorkspaceInode uint64
}

func (r RecoveryObservation) validWorkspace(data uint64) bool {
	w := r.WorkspaceInode
	return w != 0 && w != data && w != r.Pins.StateInode && w != r.Pins.ParentInode
}

type Observation struct {
	WatchRecovery, BeforeRecovery, StartRecovery RecoveryObservation `json:",omitzero"`
	Target                                       Target
	Watch                                        Exit
	Before                                       Sample
	HelperRunning, SingleStartSucceeded          bool
	BeforeMarker                                 Marker
	StartedAt, ExitedAt                          time.Duration
	Start                                        Exit
}

func (u Unit) matches(name, body string) bool {
	return u.Name == name && u.NoDropIns && u.SHA256 == fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
}

func (s Sample) down(pid int) bool {
	// Only accept stable systemd service states. A nonempty substate
	// alone could disguise auto-restart or an unreadable property.
	stopped := (s.Active == "inactive" && s.Sub == "dead") || (s.Active == "failed" && s.Sub == "failed")
	return s.Complete && s.At > 0 && stopped &&
		s.MainPID == 0 && (s.ExecPID == pid || s.ExecPID == 0) && s.Restarts == 0
}

func (e Exit) valid() bool {
	if e.ExecPID <= 1 || !e.down(e.ExecPID) || e.Active != "inactive" || e.Code != 1 ||
		e.Status != nodeclient.RevokedExitStatus || e.Result != "success" {
		return false
	}
	last := e.At
	for _, s := range e.Settle {
		// Polling is nominally every 250 ms. Reject sparse observations even
		// when the endpoints are 30 seconds apart.
		if !s.down(e.ExecPID) || s.At <= last || s.At-last > time.Second {
			return false
		}
		last = s.At
	}
	j := e.Journal
	return last-e.At >= 30*time.Second && j.Complete && j.Revoked >= 1 && j.Heartbeats >= 0 &&
		j.Exit77 >= 0 && j.Exits >= j.Exit77 && j.Failures == 0 && j.RestartCounter == 0 && j.StartLimit == 0
}

func reviewTarget(a Approval, p serviceinstall.Plan, t Target, recovery *recoveryreview.Pins) error {
	if a.Format != 4 || p.Digest != a.PlanSHA256 || serviceinstall.ValidatePlan(p) != nil ||
		p.Publication != nil || !recoveryreview.Matches(p, recovery) || !p.Config.Installer.EnableService || !p.AutomaticQualification ||
		p.Agent.Path != "/opt/shapebox-input/node-agent" || p.NodeConfig.Path != "/etc/shapebox-input/node.json" {
		return errors.New("expected approved format-4 lab plan")
	}
	data, s := p.Config.Installer.DataDir, p.Snapshot
	if (data != "/var/lib/shapebox" && data != "/var/lib/agents-cloud") || s.DataDir != data ||
		t.BootID == "" || t.BootID != s.BootID || t.MachineIDHash == "" || t.MachineIDHash != s.MachineIDHash ||
		t.FilesystemUUID == "" || t.FilesystemUUID != s.FilesystemUUID || t.MountID == "" || t.MountID != s.MountID ||
		t.DataDevice == 0 || t.DataInode == 0 || t.DataDevice != s.DataDevice || t.DataInode != s.DataInode ||
		!id32(a.NodeID) || t.NodeID != a.NodeID {
		return errors.New("target identity mismatch")
	}
	if !t.Node.matches("shapebox-node.service", p.NodeUnit) || !t.Helper.matches("shapebox-helper.service", p.HelperUnit) ||
		t.AgentSHA256 != p.Agent.SHA256 || t.Binary != "/opt/shapebox-services/releases/"+p.Agent.SHA256+"/node-agent" ||
		t.NodeConfig != servicecredentials.Directory+"/node.json" || t.HelperConfig != "/etc/shapebox-services/helper.json" ||
		t.HostState != data+"/service-agent" || t.BoundState != "/var/lib/shapebox-node" {
		return errors.New("service binding mismatch")
	}
	return nil
}

// Review covers only the two observer portions of R4. It does not evaluate
// the independent control-plane reads or grant approval for a live run.
func Review(a Approval, p serviceinstall.Plan, o Observation) error {
	if o.WatchRecovery != (RecoveryObservation{}) || o.BeforeRecovery != (RecoveryObservation{}) || o.StartRecovery != (RecoveryObservation{}) {
		return errors.New("unexpected recovery observation")
	}
	return reviewRevocation(a, p, o, nil)
}

// ReviewWithRecovery checks the same R4 evidence for the opt-in layout.
// Supply approved from the independent installation review, never from the
// observed guest. Workspace identity must remain stable across all three reads.
func ReviewWithRecovery(a Approval, p serviceinstall.Plan, o Observation, approved recoveryreview.Pins) error {
	r := o.WatchRecovery
	marker := o.Watch.Marker.Inode
	if r != o.BeforeRecovery || r != o.StartRecovery || r.Pins != approved ||
		!r.validWorkspace(o.Target.DataInode) || marker == approved.StateInode ||
		marker == approved.ParentInode || marker == r.WorkspaceInode {
		return errors.New("invalid or changed recovery directories")
	}
	return reviewRevocation(a, p, o, &approved)
}

func reviewRevocation(a Approval, p serviceinstall.Plan, o Observation, approved *recoveryreview.Pins) error {
	if err := reviewTarget(a, p, o.Target, approved); err != nil {
		return err
	}
	t := o.Target
	w, r := o.Watch, o.Start
	m := w.Marker
	if !m.Regular || m.NodeID != a.NodeID || m.UID != 61002 || m.GID != 61002 || m.Mode != 0600 ||
		m.Device != t.DataDevice || m.Inode == 0 || m.Inode == t.DataInode || m.Path != t.HostState+"/revoked.json" ||
		m != o.BeforeMarker || m != r.Marker {
		return errors.New("invalid or changed revocation marker")
	}
	if !w.valid() {
		return errors.New("incomplete revocation watch")
	}
	if !o.Before.down(w.ExecPID) || o.Before.At <= w.Settle[len(w.Settle)-1].At || !o.HelperRunning ||
		!o.SingleStartSucceeded || o.StartedAt < o.Before.At || o.ExitedAt < o.StartedAt ||
		o.ExitedAt-o.StartedAt > 10*time.Second || r.At < o.ExitedAt || r.ExecPID == w.ExecPID ||
		!r.valid() || r.Journal.Revoked != 1 || r.Journal.Exits != 1 || r.Journal.Exit77 != 1 || r.Journal.Heartbeats != 0 {
		return errors.New("invalid revoked-node start observation")
	}
	return nil
}

// RestartSnapshot is a sanitized R2 observation from a single boot. Complete
// requires successful reads of all three running services and an exhaustive
// persistent VMM inventory. Omit independently classified smoke VMMs only.
type RestartSnapshot struct {
	Complete                   bool
	At                         time.Duration
	Target                     Target
	ControlPlaneUnit           Unit
	ControlPlaneSHA256         string
	HelperConfigSHA256         string
	Recovery                   recoveryreview.Pins `json:",omitzero"`
	WorkspaceInode             uint64              `json:",omitzero"`
	NodeConfigSHA256           string              // installed configuration after the installer rewrites input paths
	ControlPlane, Node, Helper RunningUnit
	Persistent                 []VMM
}

// RunningUnit records one loaded, active/running service. Read the PID,
// invocation ID and automatic restart count together.
type RunningUnit struct {
	PID          int
	InvocationID string
	Restarts     int
}

// VMM records the host PID, /proc start ticks and full cgroup directory.
type VMM struct {
	PID        int
	StartTicks uint64
	Cgroup     string
}

const controlPlaneUnitSHA = "aaa550d4c55c72803d6472f0a5f3ed47034e493be496eebe6434869a7f8955a3"

func id32(s string) bool {
	return len(s) == 32 && strings.Trim(s, "0123456789abcdef") == ""
}

func digest64(s string) bool {
	return len(s) == sha256.Size*2 && strings.Trim(s, "0123456789abcdef") == ""
}

func (s RestartSnapshot) valid(operation, controlPlaneSHA256 string) bool {
	if !s.Complete || s.At <= 0 || s.ControlPlaneSHA256 != controlPlaneSHA256 || !digest64(s.NodeConfigSHA256) ||
		s.ControlPlaneUnit != (Unit{"shapebox-control-plane.service", controlPlaneUnitSHA, true}) ||
		len(s.Persistent) != 1 {
		return false
	}
	vm := s.Persistent[0]
	if vm.PID <= 1 || vm.PID >= 1<<22 || vm.StartTicks == 0 ||
		vm.Cgroup != hostruntime.DelegatedCgroupRoot+"/persistent/"+operation {
		return false
	}
	pids := map[int]bool{vm.PID: true}
	ids := make(map[string]bool)
	for _, u := range []RunningUnit{s.ControlPlane, s.Node, s.Helper} {
		if u.PID <= 1 || u.PID >= 1<<22 || pids[u.PID] || u.Restarts != 0 ||
			!id32(u.InvocationID) || u.InvocationID == strings.Repeat("0", 32) || ids[u.InvocationID] {
			return false
		}
		pids[u.PID], ids[u.InvocationID] = true, true
	}
	return true
}

// ReviewRestartContinuity compares the four snapshots bracketing the CP
// and node restarts, in that order. operation is the expected persistent
// leaf from independent runtime evidence. controlPlaneSHA256 must come from
// the independently verified release manifest. Only the single-VM case is in
// scope. Journal, health, command and control-plane evidence remain separate.
func ReviewRestartContinuity(a Approval, p serviceinstall.Plan, operation, controlPlaneSHA256 string, beforeCP, afterCP, beforeNode, afterNode RestartSnapshot) error {
	var pins *recoveryreview.Pins
	if beforeCP.Recovery != (recoveryreview.Pins{}) {
		pins = &beforeCP.Recovery
		observed := RecoveryObservation{Pins: *pins, WorkspaceInode: beforeCP.WorkspaceInode}
		if !observed.validWorkspace(beforeCP.Target.DataInode) {
			return errors.New("invalid recovery workspace")
		}
	} else if beforeCP.WorkspaceInode != 0 {
		return errors.New("unexpected recovery workspace")
	}
	if err := reviewTarget(a, p, beforeCP.Target, pins); err != nil {
		return err
	}
	helper, ok := serviceinstall.InstalledFileBytes(p, beforeCP.Target.HelperConfig)
	if !ok || beforeCP.HelperConfigSHA256 != fmt.Sprintf("%x", sha256.Sum256(helper)) {
		return errors.New("installed helper configuration differs from plan")
	}
	if !id32(operation) || !digest64(controlPlaneSHA256) || !beforeCP.valid(operation, controlPlaneSHA256) {
		return errors.New("invalid restart baseline")
	}
	last := beforeCP.At
	for _, s := range []RestartSnapshot{afterCP, beforeNode, afterNode} {
		if !s.valid(operation, controlPlaneSHA256) || s.At <= last || s.Target != beforeCP.Target || s.Recovery != beforeCP.Recovery ||
			s.WorkspaceInode != beforeCP.WorkspaceInode ||
			s.NodeConfigSHA256 != beforeCP.NodeConfigSHA256 || s.HelperConfigSHA256 != beforeCP.HelperConfigSHA256 ||
			s.Helper != beforeCP.Helper || s.Persistent[0] != beforeCP.Persistent[0] {
			return errors.New("restart target or persistent process changed")
		}
		last = s.At
	}
	if afterCP.ControlPlane.PID == beforeCP.ControlPlane.PID ||
		afterCP.ControlPlane.InvocationID == beforeCP.ControlPlane.InvocationID ||
		beforeNode.ControlPlane != afterCP.ControlPlane || afterNode.ControlPlane != afterCP.ControlPlane ||
		afterCP.Node != beforeCP.Node || beforeNode.Node != beforeCP.Node ||
		afterNode.Node.PID == beforeNode.Node.PID || afterNode.Node.InvocationID == beforeNode.Node.InvocationID ||
		afterNode.Node.InvocationID == beforeCP.ControlPlane.InvocationID {
		return errors.New("unexpected service restart sequence")
	}
	return nil
}
