// Package lw9review compares offline LW9 observations with a separately
// approved format-4 install. It never loads a path or operates a service.
package lw9review

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/servicecredentials"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

const (
	unit  = "shapebox-node.service"
	group = "/system.slice/" + unit
	state = "/var/lib/shapebox-node"
)

// Approval is retained independently from the observed plan and guest.
// PlanSHA256 is the installer's plan_sha256, not a hash of the JSON file.
type Approval struct {
	Format             int
	PlanSHA256, NodeID string
}

type Object struct{ Device, Inode uint64 }

// Observation contains metadata only. UIDProcesses maps every process of
// the node UID to its unified cgroup. Credential paths and the bind target
// are observed in the main process mount namespace.
type Observation struct {
	MachineIDHash, BootID, FilesystemUUID, MountID string
	DataObject                                     Object
	Unit, UnitSHA256, AgentSHA256                  string
	ActiveState, SubState, ControlGroup            string
	ActiveFor                                      time.Duration
	MainPID, NamespacePID                          int
	UID, GID                                       uint32
	UIDProcesses                                   map[int]string
	CgroupProcs                                    []int
	Freeze, Frozen                                 string
	NoDropIns, UIDScanComplete                     bool
	HostState, NodeState                           string
	HostObject, BoundObject                        Object
	NodeID, NodeConfig, PublicationBackend         string
	Reconciliation, CredentialsReadOnly            bool
	// Keys are paths. A true value records a regular root-owned, singly
	// linked, non-writable file with trusted ancestors in that namespace.
	ProtectedFiles map[string]bool
	Backend        publicationconfig.File
	// PublicationCASHA256 comes from the mounted certificate bytes, separately
	// from the digest declared inside the generated backend configuration.
	PublicationCASHA256 string
}

// Binding deliberately excludes observer credentials, commands and process IDs.
type Binding struct {
	Unit, Cgroup, HostState, NodeConfig, PublicationBackend, PublicationCredentials string
}

// Only reject contradictions visible in the approved endpoint. DNS and
// evidence of the provider VM's identity remain separate live checks.
func providerEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || !strings.HasPrefix(endpoint, "https://") || u.Hostname() == "" {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.WithZone("").Unmap()
		return !ip.IsLoopback() && !ip.IsUnspecified()
	}
	return host != "localhost" && !strings.HasSuffix(host, ".localhost")
}

func Review(a Approval, p serviceinstall.Plan, o Observation) (Binding, error) {
	if a.Format != 4 || a.PlanSHA256 != p.Digest || p.Publication == nil || serviceinstall.ValidatePlan(p) != nil ||
		!p.Config.Installer.EnableService || !p.AutomaticQualification {
		return Binding{}, errors.New("reviewed managed publication plan required")
	}
	data := p.Config.Installer.DataDir
	if (data != "/var/lib/agents-cloud" && data != "/var/lib/shapebox") ||
		p.Snapshot.BootID == "" || p.Snapshot.BootID != o.BootID ||
		p.Snapshot.FilesystemUUID != o.FilesystemUUID || p.Snapshot.MachineIDHash == "" || p.Snapshot.MachineIDHash != o.MachineIDHash ||
		p.Snapshot.MountID == "" || p.Snapshot.MountID != o.MountID ||
		o.DataObject.Device == 0 || o.DataObject.Inode == 0 || o.DataObject != (Object{p.Snapshot.DataDevice, p.Snapshot.DataInode}) ||
		len(a.NodeID) != 32 || strings.Trim(a.NodeID, "0123456789abcdef") != "" || o.NodeID != a.NodeID {
		return Binding{}, errors.New("target identity mismatch")
	}
	if o.Unit != unit || o.UnitSHA256 != fmt.Sprintf("%x", sha256.Sum256([]byte(p.NodeUnit))) ||
		o.AgentSHA256 != p.Agent.SHA256 || !o.NoDropIns ||
		o.ActiveState != "active" || o.SubState != "running" || o.ActiveFor < 70*time.Second ||
		o.UID != p.Account.UID || o.GID != p.Account.GID || o.MainPID <= 1 || o.NamespacePID != o.MainPID {
		return Binding{}, errors.New("node service mismatch")
	}
	if !o.UIDScanComplete || o.ControlGroup != group || o.UIDProcesses[o.MainPID] != group ||
		len(o.CgroupProcs) != 1 || o.CgroupProcs[0] != o.MainPID || len(o.UIDProcesses) != 1 ||
		o.Freeze != "0" || o.Frozen != "0" {
		return Binding{}, errors.New("node cgroup mismatch")
	}
	if o.HostState != data+"/service-agent" || o.NodeState != state || o.HostObject.Device != p.Snapshot.DataDevice ||
		o.HostObject.Inode == 0 || o.HostObject == o.DataObject || o.HostObject != o.BoundObject {
		return Binding{}, errors.New("node state bind mismatch")
	}
	expected := p.Publication.Source
	expected.CredentialsFile = servicecredentials.PublicationCredentialsPath
	if ca := p.Publication.CA; ca != nil {
		if !o.ProtectedFiles[servicecredentials.PublicationCAPath] || o.PublicationCASHA256 != ca.SHA256 {
			return Binding{}, errors.New("publication CA observation mismatch")
		}
		expected.CAFile = servicecredentials.PublicationCAPath
		expected.ManagedCASHA256 = ca.SHA256
	} else if _, present := o.ProtectedFiles[servicecredentials.PublicationCAPath]; present || o.PublicationCASHA256 != "" {
		return Binding{}, errors.New("unplanned publication CA")
	}
	if !o.ProtectedFiles[servicecredentials.Directory+"/node.json"] ||
		!o.ProtectedFiles[servicecredentials.PublicationBackendPath] ||
		!o.ProtectedFiles[servicecredentials.PublicationCredentialsPath] ||
		!o.CredentialsReadOnly || !o.Reconciliation || o.NodeConfig != servicecredentials.Directory+"/node.json" ||
		o.PublicationBackend != servicecredentials.PublicationBackendPath || o.Backend != expected ||
		!providerEndpoint(expected.Destination.Endpoint) || expected.Destination.AllowLoopbackHTTP ||
		expected.Destination.Scope != "independent_unqualified" || expected.Role != "publisher" {
		return Binding{}, errors.New("publisher credential or destination mismatch")
	}
	return Binding{unit, "/sys/fs/cgroup" + group, o.HostState, o.NodeConfig, o.PublicationBackend, expected.CredentialsFile}, nil
}
