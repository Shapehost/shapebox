//go:build linux

package nodeteardown

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// The fixture simulates serviceinstall.Apply stage by stage below a root
// prefix, with the real owners (root and 61002), so it needs root. Run in
// an unprivileged container as root (labci-README.md).

const (
	fxData    = "/var/lib/td-data"
	fxBoot    = "01234567-89ab-cdef-0123-456789abcdef"
	fxMachine = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	fxNodeID  = "node-0123456789abcdef"
	fxFSUUID  = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
)

type fixture struct {
	t       *testing.T
	root    string
	ip      serviceinstall.Plan
	env     Environment
	units   map[string]serviceinstall.ServiceState
	agent   []byte
	server  []byte
	nodeCA  []byte
	profile []byte
	trust   []byte
	mounts  []string
	// recordDevice is the install writer's stat seam: it maps the device
	// numbers record writes into complete.json (records written in an
	// earlier boot under another device number). nil: the live number.
	recordDevice func(uint64) uint64
}

type fixtureOptions struct {
	checkpointInputs bool
	enable           bool
	workspace        bool
	forwarding       bool
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("teardown fixture writes root- and 61002-owned files; run as root in a disposable container")
	}
}

func newFixture(t *testing.T, o fixtureOptions) *fixture {
	t.Helper()
	requireRoot(t)
	return newFixtureAt(t, o, t.TempDir(), fxData)
}

func newFixtureAt(t *testing.T, o fixtureOptions, root, data string) *fixture {
	t.Helper()
	requireRoot(t)
	f := &fixture{t: t, root: root, units: map[string]serviceinstall.ServiceState{}}
	if root != "/" {
		if err := os.Chmod(f.root, 0755); err != nil {
			t.Fatal(err)
		}

		for _, d := range []string{"/etc", "/etc/systemd", "/etc/systemd/system", "/etc/systemd/system/multi-user.target.wants", "/opt", "/var", "/var/lib", "/etc/source", "/run", "/run/netns", "/sys", "/sys/cgroup"} {
			f.mkdir(d, 0755, 0, 0)
		}
		f.mkdir(data, 0700, 0, 0)
	} else {
		guardComposedInstall(t, data, o.checkpointInputs)
		f.mkdir("/etc/systemd", 0755, 0, 0)
		f.mkdir("/etc/source", 0755, 0, 0)
		f.mkdir(serviceinstall.TeardownUnitDir, 0755, 0, 0)
		f.mkdir(serviceinstall.TeardownWantsDir, 0755, 0, 0)
	}
	f.agent = []byte("#!/bin/false\nnode-agent fixture\n")
	f.server = []byte("server-ca fixture\n")
	f.nodeCA = []byte("node-ca fixture\n")
	a := installer.Artifact{Kind: "node-agent", Path: "/opt/source/node-agent", SHA256: sha(f.agent)}
	nc, _ := json.Marshal(nodeclient.Config{ServerURL: "https://cp.example", ServerCAFile: "/etc/source/server.pem", NodeCAFile: "/etc/source/node.pem", TicketFile: "/etc/source/ticket", StateDirectory: "/var/lib/source-state"})
	pre, _ := json.Marshal(installer.Config{DataDir: data, Artifacts: []installer.Artifact{a}, MinMemoryBytes: 1, MinDiskBytes: 1, NodeConfigFile: "/etc/source/node.json"})
	f.write("/etc/source/node.json", nc, 0600, 0, 0)
	f.write("/etc/source/preflight.json", pre, 0600, 0, 0)
	c := serviceinstall.Config{Installer: installer.Config{DataDir: data, Artifacts: []installer.Artifact{a}, MinMemoryBytes: 1, MinDiskBytes: 1, NodeConfigFile: "/etc/source/node.json", EnableService: o.enable}, HelperPreflightFile: "/etc/source/preflight.json"}
	st := f.stat(data)
	created := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	p := serviceinstall.Plan{Version: 1, CreatedAt: created, Config: c, Agent: a, Account: serviceinstall.Account{Name: "shapebox", UID: serviceinstall.UID, GID: serviceinstall.GID, Home: "/nonexistent", Shell: "/usr/sbin/nologin"},
		NodeConfig: serviceinstall.Pin{Path: c.Installer.NodeConfigFile, SHA256: sha(nc)}, ServerCA: serviceinstall.Pin{Path: "/etc/source/server.pem", SHA256: sha(f.server)}, NodeCA: serviceinstall.Pin{Path: "/etc/source/node.pem", SHA256: sha(f.nodeCA)}, HelperPreflight: serviceinstall.Pin{Path: c.HelperPreflightFile, SHA256: sha(pre)},
		Snapshot: installer.Snapshot{Status: "PreflightPassed", ObservedAt: created, DataDir: data, MachineIDHash: fxMachine, BootID: fxBoot, FilesystemUUID: fxFSUUID, MountID: "42", DataDevice: uint64(st.Dev), DataInode: st.Ino, Artifacts: []installer.ArtifactObservation{{Kind: a.Kind, Path: a.Path, SHA256: a.SHA256, SizeBytes: int64(len(f.agent))}}}}
	if o.workspace {
		prof, _ := json.Marshal(hostruntime.Profile{Version: 1, Workspace: data + "/runtime", CgroupRoot: hostruntime.DelegatedCgroupRoot})
		f.profile = prof
		f.write("/etc/source/smoke.json", prof, 0600, 0, 0)
		p.Config.SmokeProfileFile = "/etc/source/smoke.json"
		p.SmokeProfile = &serviceinstall.Pin{Path: "/etc/source/smoke.json", SHA256: sha(prof)}
	}
	if o.forwarding {
		p.Config.ManagedIPv4Forwarding = true
		p.Forwarding = &serviceinstall.ForwardingPlan{Before: serviceinstall.ForwardingSnapshot{BootID: fxBoot, Kernel: "6.8.0-fixture", Namespace: "net:[1]", Interfaces: map[string]int{}, Values: map[string]int{"ip_forward": 0, "all/forwarding": 0, "default/forwarding": 0, "all/accept_redirects": 1}}}
	}
	f.ip = serviceinstall.SealPlan(p)
	if err := serviceinstall.ValidatePlan(f.ip); err != nil {
		t.Fatal("fixture plan invalid:", err)
	}
	for _, u := range []string{serviceinstall.NodeUnitName, serviceinstall.HelperUnitName, serviceinstall.NetworkUnitName} {
		f.units[u] = serviceinstall.ServiceState{LoadState: "not-found", ActiveState: "inactive"}
	}
	f.env = Environment{Root: f.root, RootUID: 0, RootGID: 0, ServiceUID: serviceinstall.UID, ServiceGID: serviceinstall.GID,
		Units:      func(_ context.Context, u string) (serviceinstall.ServiceState, error) { return f.units[u], nil },
		Mounts:     func() ([]string, error) { return f.mounts, nil },
		Drain:      func(context.Context, hostruntime.Profile) error { return nil },
		CgroupRoot: "/sys/cgroup/helper", NetnsDir: "/run/netns"}
	f.live(func(*liveHost) {})
	return f
}

// liveHost is the fixture's live host: the facts, the DATA filesystem UUID
// and whether DATA's device number was renumbered (a reboot that gave the
// same filesystem another st_dev, INS-43).
type liveHost struct {
	HostFacts
	FilesystemUUID string
	Renumbered     bool
}

// renumberedDevice is the st_dev a renumbered device gets in these tests: a
// minor 16 apart, like dm 253:16 and 253:0.
func renumberedDevice(dev uint64) uint64 { return dev ^ 0x10 }

// live installs the edited default live host as env.Facts,
// env.FilesystemUUID and the renumber seam. The UUID reader answers only for
// a descriptor of the directory now at DATA (same device and inode): a UUID
// read on any other descriptor, such as the parent's or the root's, fails,
// so every plan and apply test pins the same-descriptor rule.
func (f *fixture) live(edit func(*liveHost)) {
	h := liveHost{HostFacts: HostFacts{MachineIDHash: fxMachine, BootID: fxBoot, Hostname: "td-host", MountID: "42"}, FilesystemUUID: fxFSUUID}
	edit(&h)
	f.env.Facts = func(context.Context, serviceinstall.Plan) (HostFacts, error) { return h.HostFacts, nil }
	f.env.FilesystemUUID = func(fd int) (string, error) {
		var got, data syscall.Stat_t
		if err := syscall.Fstat(fd, &got); err != nil {
			return "", err
		}
		if err := syscall.Lstat(f.host(f.ip.Config.Installer.DataDir), &data); err != nil {
			return "", err
		}
		if got.Dev != data.Dev || got.Ino != data.Ino {
			return "", errors.New("fixture: UUID read on a descriptor other than DATA")
		}
		if h.FilesystemUUID == "" {
			return "", syscall.ENOTTY
		}
		return h.FilesystemUUID, nil
	}
	f.env.renumber = nil
	if h.Renumbered {
		f.env.renumber = renumberedDevice
	}
}

func (f *fixture) host(p string) string { return filepath.Join(f.root, p) }

func (f *fixture) mkdir(p string, mode os.FileMode, uid, gid int) {
	f.t.Helper()
	if err := os.Mkdir(f.host(p), mode); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(f.host(p), mode); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chown(f.host(p), uid, gid); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) write(p string, b []byte, mode os.FileMode, uid, gid int) {
	f.t.Helper()
	if err := os.WriteFile(f.host(p), b, mode); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chmod(f.host(p), mode); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Chown(f.host(p), uid, gid); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) stat(p string) *syscall.Stat_t {
	f.t.Helper()
	info, err := os.Lstat(f.host(p))
	if err != nil {
		f.t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t)
}

// intent writes the journal and its intent exactly as Apply does.
func (f *fixture) intent() {
	f.mkdir(f.ip.Config.Installer.DataDir+"/service-install", 0700, 0, 0)
	b := `{"version":1,"plan_sha256":"` + f.ip.Digest + `","uid":61002,"gid":61002}`
	f.write(f.ip.Config.Installer.DataDir+"/service-install/intent.json", []byte(b), 0600, 0, 0)
}

// directories creates Apply's directories, in order, stopping after n.
func (f *fixture) directories(n int) {
	for i, d := range serviceinstall.TeardownLayoutOf(f.ip).Directories {
		if i >= n {
			return
		}
		f.mkdir(d.Path, os.FileMode(d.Mode), int(d.UID), int(d.GID))
	}
}

// content returns the bytes Apply writes for an installed file.
func (f *fixture) content(path string) []byte {
	f.t.Helper()
	switch path {
	case serviceinstall.TeardownReleaseRoot + "/releases/" + f.ip.Agent.SHA256 + "/node-agent":
		return f.agent
	case serviceinstall.TeardownConfigRoot + "/server-ca.pem":
		return f.server
	case serviceinstall.TeardownConfigRoot + "/node-ca.pem":
		return f.nodeCA
	case serviceinstall.TeardownConfigRoot + "/smoke-profile.json":
		return f.profile
	case serviceinstall.TeardownConfigRoot + "/runtime-trust.json":
		return f.trust
	case serviceinstall.TeardownConfigRoot + "/ticket":
		return []byte("ticket-secret-fixture")
	}
	if b, ok := serviceinstall.InstalledFileBytes(f.ip, path); ok {
		return b
	}
	if pin, ok := serviceinstall.TeardownSourcePin(f.ip, path); ok {
		src, err := os.ReadFile(f.host(pin.Path))
		if err != nil {
			f.t.Fatal(err)
		}
		b, err := serviceinstall.DeriveTeardownFile(f.ip, path, src)
		if err != nil {
			f.t.Fatal(err)
		}
		return b
	}
	f.t.Fatal("no fixture bytes for", path)
	return nil
}

// files writes the first n installed files (layout order).
func (f *fixture) files(n int) {
	for i, file := range serviceinstall.TeardownLayoutOf(f.ip).Files {
		if i >= n {
			return
		}
		f.write(file.Path, f.content(file.Path), os.FileMode(file.Mode), 0, 0)
	}
}

func (f *fixture) loadUnits() {
	for _, u := range serviceinstall.TeardownLayoutOf(f.ip).Units {
		state := "disabled"
		if f.ip.Config.Installer.EnableService {
			state = "enabled"
		}
		f.units[u] = serviceinstall.ServiceState{LoadState: "loaded", ActiveState: "failed", FragmentPath: serviceinstall.TeardownUnitDir + "/" + u, UnitFileState: state}
	}
}

func (f *fixture) record(path string, mode uint32, hashed bool) serviceinstall.InstallRecord {
	st := f.stat(path)
	r := serviceinstall.InstallRecord{Path: path, Mode: mode, Device: uint64(st.Dev), Inode: st.Ino, UID: st.Uid, GID: st.Gid}
	if f.recordDevice != nil {
		r.Device = f.recordDevice(r.Device)
	}
	if hashed {
		b, err := os.ReadFile(f.host(path))
		if err != nil {
			f.t.Fatal(err)
		}
		r.SHA256 = sha(b)
	}
	return r
}

// complete performs the whole install, the enable links when planned, and
// writes complete.json from the live identities, as Apply does after health.
func (f *fixture) complete() {
	l := serviceinstall.TeardownLayoutOf(f.ip)
	f.intent()
	f.directories(len(l.Directories))
	f.files(len(l.Files))
	if l.EnableLinks {
		for _, u := range []string{serviceinstall.HelperUnitName, serviceinstall.NodeUnitName} {
			if err := os.Symlink(serviceinstall.TeardownUnitDir+"/"+u, f.host(serviceinstall.TeardownWantsDir+"/"+u)); err != nil {
				f.t.Fatal(err)
			}
		}
	}
	f.loadUnits()
	done := serviceinstall.InstallCompletion{Version: 1, PlanDigest: f.ip.Digest}
	for _, file := range l.Files {
		done.Files = append(done.Files, f.record(file.Path, file.Mode, !file.Secret))
	}
	done.State = f.record(l.State, 0700, false)
	done.MountTarget = f.record(serviceinstall.TeardownMountTarget, 0700, false)
	b, _ := json.Marshal(done)
	f.write(f.ip.Config.Installer.DataDir+"/service-install/complete.json", b, 0600, 0, 0)
}

// enroll writes the node agent's identity into service-agent.
func (f *fixture) enroll(nodeID string) {
	b, _ := json.Marshal(map[string]any{"key_pem": "LS0tLS1CRUdJTiBQUklWQVRF", "node_id": nodeID, "sequence": 3})
	f.write(f.ip.Config.Installer.DataDir+"/service-agent/identity.json", b, 0600, int(serviceinstall.UID), int(serviceinstall.GID))
}

func (f *fixture) build() (Plan, error) {
	f.t.Helper()
	return Build(context.Background(), f.env, Input{InstallPlan: f.ip, InstallPlanFileSHA256: strings.Repeat("a", 64)})
}

func (f *fixture) mustBuild() Plan {
	f.t.Helper()
	p, err := f.build()
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}

func hasUnattributed(p Plan, object, reason string) bool {
	for _, u := range p.Unattributed {
		if u.Object == object && u.Reason == reason {
			return true
		}
	}
	return false
}

func objectOf(p Plan, path string) (Object, bool) {
	for _, o := range p.Objects {
		if o.Path == path {
			return o, true
		}
	}
	return Object{}, false
}

func refusalOf(err error) string {
	if r, ok := err.(*Refusal); ok {
		return r.Reason
	}
	return ""
}
