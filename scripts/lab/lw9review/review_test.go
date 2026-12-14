package lw9review

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/publicationconfig"
	"github.com/shapehost/shapebox/internal/servicecredentials"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func fixture(t *testing.T, data string) (Approval, serviceinstall.Plan, Observation) {
	t.Helper()
	now := time.Unix(1780000000, 0).UTC()
	sha := strings.Repeat("a", 64)
	agent := installer.Artifact{Kind: "node-agent", Path: "/opt/source/node-agent", SHA256: sha}
	pin := func(name string) serviceinstall.Pin {
		return serviceinstall.Pin{Path: "/etc/source/" + name, SHA256: sha}
	}
	backend := publicationconfig.File{Role: "publisher", CredentialsFile: "/etc/source/store.json",
		Destination: publicationconfig.Destination{Version: 1, ID: "lab", Scope: "independent_unqualified", Endpoint: "https://store.example.org", Bucket: "shapebox", Prefix: "lab/test", Region: "us-east-1", Contract: "s3-conditional-sha256-v1"}}
	id, err := backend.Destination.Identity()
	if err != nil {
		t.Fatal(err)
	}
	trust, profile := pin("runtime.json"), pin("profile.json")
	p := serviceinstall.Plan{
		Version: 1, CreatedAt: now, AutomaticQualification: true,
		Account: serviceinstall.Account{Name: "shapebox", UID: 61002, GID: 61002, Home: "/nonexistent", Shell: "/usr/sbin/nologin"},
		Agent:   agent, NodeConfig: pin("node.json"), ServerCA: pin("server.pem"), NodeCA: pin("node.pem"), HelperPreflight: pin("preflight.json"), RuntimeTrust: &trust, SmokeProfile: &profile,
		Publication: &serviceinstall.PublicationPlan{Backend: pin("backend.json"), Source: backend, Identity: id},
		Snapshot:    installer.Snapshot{Status: "PreflightPassed", ObservedAt: now, DataDir: data, MachineIDHash: sha, MountID: "42", DataDevice: 25, DataInode: 12, FilesystemUUID: "c2b3c4d5-1234-4321-8123-456789012345", BootID: "a2b3c4d5-1234-4321-8123-456789012345", Artifacts: []installer.ArtifactObservation{{Kind: agent.Kind, Path: agent.Path, SHA256: sha, SizeBytes: 10}}},
	}
	p.Config = serviceinstall.Config{
		Installer:           installer.Config{EnableService: true, DataDir: data, Artifacts: []installer.Artifact{agent}, MinMemoryBytes: 1, MinDiskBytes: 1, NodeConfigFile: p.NodeConfig.Path},
		HelperPreflightFile: p.HelperPreflight.Path, SmokeProfileFile: profile.Path,
		Publication: &serviceinstall.PublicationConfig{BackendFile: p.Publication.Backend.Path},
		Runtime:     &serviceinstall.RuntimeConfig{TrustFile: trust.Path, Capacity: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}},
	}
	p = serviceinstall.SealPlan(p)
	if err := serviceinstall.ValidatePlan(p); err != nil {
		t.Fatal(err)
	}
	a := Approval{4, p.Digest, strings.Repeat("b", 32)}
	const dir = "/run/credentials/shapebox-node.service/"
	backend.CredentialsFile = dir + "publication-credentials.json"
	o := Observation{
		BootID: p.Snapshot.BootID, MachineIDHash: sha, FilesystemUUID: p.Snapshot.FilesystemUUID, MountID: "42", DataObject: Object{25, 12},
		Unit: "shapebox-node.service", UnitSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(p.NodeUnit))), AgentSHA256: sha, NoDropIns: true,
		ActiveState: "active", SubState: "running", ActiveFor: 70 * time.Second, MainPID: 456, NamespacePID: 456, UID: 61002, GID: 61002,
		ControlGroup: "/system.slice/shapebox-node.service", UIDProcesses: map[int]string{456: "/system.slice/shapebox-node.service"}, UIDScanComplete: true, CgroupProcs: []int{456}, Freeze: "0", Frozen: "0",
		HostState: data + "/service-agent", NodeState: "/var/lib/shapebox-node", HostObject: Object{25, 13}, BoundObject: Object{25, 13},
		NodeID: a.NodeID, NodeConfig: dir + "node.json", PublicationBackend: dir + "publication-backend.json", Reconciliation: true, CredentialsReadOnly: true, Backend: backend,
		ProtectedFiles: map[string]bool{dir + "node.json": true, dir + "publication-backend.json": true, backend.CredentialsFile: true},
	}
	return a, p, o
}

func TestReview(t *testing.T) {
	for _, data := range []string{"/var/lib/agents-cloud", "/var/lib/shapebox"} {
		a, p, o := fixture(t, data)
		got, err := Review(a, p, o)
		want := Binding{"shapebox-node.service", "/sys/fs/cgroup/system.slice/shapebox-node.service", data + "/service-agent", o.NodeConfig, o.PublicationBackend, o.Backend.CredentialsFile}
		if err != nil || got != want {
			t.Fatal(got, err)
		}
		for _, directive := range []string{"BindPaths=" + want.HostState + ":" + o.NodeState, "--config " + o.NodeConfig, "LoadCredential=publication-backend.json:/etc/shapebox-services/publication-backend.json", "LoadCredential=publication-credentials.json:/etc/shapebox-services/publication-credentials.json"} {
			if !strings.Contains(p.NodeUnit, directive+"\n") {
				t.Fatal("installer contract changed", directive)
			}
		}
	}
}

func TestRefuseObservation(t *testing.T) {
	for name, change := range map[string]func(*Observation){
		"old boot":              func(o *Observation) { o.BootID = "" },
		"remounted":             func(o *Observation) { o.MountID = "43" },
		"other node":            func(o *Observation) { o.NodeID = strings.Repeat("c", 32) },
		"legacy unit":           func(o *Observation) { o.Unit = "agents-cloud-node.service" },
		"unit drift":            func(o *Observation) { o.UnitSHA256 = o.AgentSHA256 },
		"binary drift":          func(o *Observation) { o.AgentSHA256 = o.UnitSHA256 },
		"drop-in":               func(o *Observation) { o.NoDropIns = false },
		"pacing":                func(o *Observation) { o.ActiveFor -= time.Nanosecond },
		"inactive":              func(o *Observation) { o.ActiveState = "failed" },
		"different namespace":   func(o *Observation) { o.NamespacePID++ },
		"privileged":            func(o *Observation) { o.UID = 0 },
		"wrong group":           func(o *Observation) { o.GID = 0 },
		"old cgroup":            func(o *Observation) { o.ControlGroup = "/system.slice/agents-cloud-node.service" },
		"proc disagrees":        func(o *Observation) { o.UIDProcesses[o.MainPID] += "/child" },
		"shared UID":            func(o *Observation) { o.UIDProcesses[999] = "/user.slice" },
		"incomplete UID census": func(o *Observation) { o.UIDScanComplete = false },
		"wrong member":          func(o *Observation) { o.CgroupProcs[0]++ },
		"freeze pending":        func(o *Observation) { o.Freeze = "1" },
		"still frozen":          func(o *Observation) { o.Frozen = "1" },
		"wrong host tree":       func(o *Observation) { o.HostState = o.NodeState },
		"bind drift":            func(o *Observation) { o.BoundObject.Inode++ },
		"data root":             func(o *Observation) { o.BoundObject, o.HostObject = o.DataObject, o.DataObject },
		"wrong filesystem":      func(o *Observation) { o.BoundObject.Device++; o.HostObject.Device++ },
		"host config":           func(o *Observation) { o.NodeConfig = "/etc/shapebox-services/node.json" },
		"old credentials": func(o *Observation) {
			o.PublicationBackend = "/run/credentials/agents-cloud-node.service/publication-backend.json"
		},
		"worker disabled":      func(o *Observation) { o.Reconciliation = false },
		"writable credentials": func(o *Observation) { o.CredentialsReadOnly = false },
		"missing file":         func(o *Observation) { delete(o.ProtectedFiles, o.Backend.CredentialsFile) },
		"observer path":        func(o *Observation) { o.Backend.CredentialsFile = "/run/observer" },
		"other bucket":         func(o *Observation) { o.Backend.Destination.Bucket = "foreign" },
		"other endpoint":       func(o *Observation) { o.Backend.Destination.Endpoint = "https://other.example.org" },
		"wrong role":           func(o *Observation) { o.Backend.Role = "collector" },
	} {
		t.Run(name, func(t *testing.T) {
			a, p, o := fixture(t, "/var/lib/agents-cloud")
			change(&o)
			if got, err := Review(a, p, o); err == nil || got != (Binding{}) {
				t.Fatal("unsafe observation returned a binding")
			}
		})
	}
}

func TestRefusePlan(t *testing.T) {
	a, p, o := fixture(t, "/var/lib/shapebox")
	refuse := func(a Approval, p serviceinstall.Plan) {
		t.Helper()
		if got, err := Review(a, p, o); err == nil || got != (Binding{}) {
			t.Fatal("unsafe plan returned a binding")
		}
	}
	refuse(Approval{3, p.Digest, a.NodeID}, p)
	refuse(Approval{4, p.Agent.SHA256, a.NodeID}, p)
	q := p
	q.NodeUnit += "User=root\n"
	refuse(a, q)
	q = p
	q.Publication = nil
	q.Config.Publication = nil
	q = serviceinstall.SealPlan(q)
	if err := serviceinstall.ValidatePlan(q); err != nil {
		t.Fatal(err)
	}
	refuse(Approval{4, q.Digest, a.NodeID}, q)
	p.Publication.Source.Role = "collector"
	o.Backend.Role = "collector"
	p = serviceinstall.SealPlan(p)
	if err := serviceinstall.ValidatePlan(p); err != nil {
		t.Fatal(err)
	}
	refuse(Approval{4, p.Digest, a.NodeID}, p)
}

func TestRefuseLocalPublisher(t *testing.T) {
	a, p, o := fixture(t, "/var/lib/shapebox")
	// The installer permits local stores over HTTPS. Both copies agree here,
	// but the LW9 provider VM requires an independent destination.
	p.Publication.Source.Destination.Scope = "local"
	o.Backend.Destination.Scope = "local"
	id, err := p.Publication.Source.Destination.Identity()
	if err != nil {
		t.Fatal(err)
	}
	p.Publication.Identity = id
	p = serviceinstall.SealPlan(p)
	if err := serviceinstall.ValidatePlan(p); err != nil {
		t.Fatal(err)
	}
	a.PlanSHA256 = p.Digest
	if got, err := Review(a, p, o); err == nil || got != (Binding{}) {
		t.Fatal("local provider returned an LW9 binding")
	}
}

func managedCAFixture(t *testing.T) (Approval, serviceinstall.Plan, Observation) {
	t.Helper()
	a, p, o := fixture(t, "/var/lib/shapebox")
	const mounted = servicecredentials.PublicationCAPath
	ca := serviceinstall.Pin{Path: "/etc/source/lab-ca.pem", SHA256: strings.Repeat("b", 64)}
	o.ProtectedFiles[mounted] = true

	p.Publication.Source.CAFile = ca.Path
	p.Publication.CA = &ca
	p = serviceinstall.SealPlan(p)
	a.PlanSHA256 = p.Digest
	o.UnitSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(p.NodeUnit)))
	o.Backend.CAFile = mounted
	o.Backend.ManagedCASHA256 = ca.SHA256
	o.PublicationCASHA256 = ca.SHA256
	return a, p, o
}

func TestManagedPublisherCA(t *testing.T) {
	const mounted = servicecredentials.PublicationCAPath
	a, p, o := fixture(t, "/var/lib/shapebox")
	o.ProtectedFiles[mounted] = true
	if _, err := Review(a, p, o); err == nil {
		t.Fatal("unplanned CA accepted")
	}
	a, p, o = managedCAFixture(t)
	ca := p.Publication.CA
	if _, err := Review(a, p, o); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Observation){
		"source path":           func(v *Observation) { v.Backend.CAFile = ca.Path },
		"wrong backend digest":  func(v *Observation) { v.Backend.ManagedCASHA256 = v.AgentSHA256 },
		"missing observation":   func(v *Observation) { v.PublicationCASHA256 = "" },
		"wrong observed digest": func(v *Observation) { v.PublicationCASHA256 = v.AgentSHA256 },
		"unprotected": func(v *Observation) {
			v.ProtectedFiles = map[string]bool{}
			for k, b := range o.ProtectedFiles {
				if k != mounted {
					v.ProtectedFiles[k] = b
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			v := o
			change(&v)
			if b, err := Review(a, p, v); err == nil || b != (Binding{}) {
				t.Fatal("unexpected binding", b)
			}
		})
	}
}

func TestProviderCannotBeTheNode(t *testing.T) {
	for _, host := range []string{"127.0.0.1:9000", "127.1.2.3", "[::1]", "[::ffff:127.0.0.1]", "0.0.0.0", "[::]", "LOCALHOST.", "s3.localhost"} {
		t.Run(host, func(t *testing.T) {
			a, p, o := managedCAFixture(t)
			p.Publication.Source.Destination.Endpoint = "https://" + host
			id, err := p.Publication.Source.Destination.Identity()
			if err != nil {
				t.Fatal(err)
			}
			p.Publication.Identity = id
			p = serviceinstall.SealPlan(p)
			if err := serviceinstall.ValidatePlan(p); err != nil {
				t.Fatal(err)
			}
			a.PlanSHA256 = p.Digest
			o.Backend.Destination = p.Publication.Source.Destination
			if b, err := Review(a, p, o); err == nil || b != (Binding{}) {
				t.Fatal("accepted a local address for the separate provider VM")
			}
		})
	}
	if providerEndpoint("http://store.example.org") || !providerEndpoint("https://192.168.10.3:9000") {
		t.Fatal("provider endpoint scheme or LAN address")
	}
}
