package m1review

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/scripts/lab/internal/recoveryreview"
)

func fixture(t *testing.T, data string) (Approval, serviceinstall.Plan, Observation) {
	t.Helper()
	return revocationFixture(t, data, false)
}

func revocationFixture(t *testing.T, data string, recovery bool) (Approval, serviceinstall.Plan, Observation) {
	t.Helper()
	now := time.Unix(1780000000, 0).UTC()
	sha := strings.Repeat("a", 64)
	agent := installer.Artifact{Kind: "node-agent", Path: "/opt/shapebox-input/node-agent", SHA256: sha}
	pin := func(name string) serviceinstall.Pin {
		return serviceinstall.Pin{Path: "/etc/shapebox-input/" + name, SHA256: sha}
	}
	trust, profile := pin("runtime-trust.json"), pin("smoke-profile.json")
	p := serviceinstall.Plan{
		Version: 1, CreatedAt: now, AutomaticQualification: true,
		Account: serviceinstall.Account{Name: "shapebox", UID: 61002, GID: 61002, Home: "/nonexistent", Shell: "/usr/sbin/nologin"},
		Agent:   agent, NodeConfig: pin("node.json"), ServerCA: pin("server-ca.pem"), NodeCA: pin("node-ca.pem"), HelperPreflight: pin("preflight.json"), RuntimeTrust: &trust, SmokeProfile: &profile,
		Snapshot: installer.Snapshot{Status: "PreflightPassed", ObservedAt: now, DataDir: data, MachineIDHash: sha, MountID: "42", DataDevice: 25, DataInode: 12, FilesystemUUID: "c2b3c4d5-1234-4321-8123-456789012345", BootID: "a2b3c4d5-1234-4321-8123-456789012345", Artifacts: []installer.ArtifactObservation{{Kind: agent.Kind, Path: agent.Path, SHA256: sha, SizeBytes: 10}}},
	}
	p.Config = serviceinstall.Config{
		Installer:           installer.Config{EnableService: true, DataDir: data, Artifacts: []installer.Artifact{agent}, MinMemoryBytes: 1, MinDiskBytes: 1, NodeConfigFile: p.NodeConfig.Path},
		HelperPreflightFile: p.HelperPreflight.Path, SmokeProfileFile: profile.Path,
		Runtime: &serviceinstall.RuntimeConfig{TrustFile: trust.Path, Capacity: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}},
	}
	p.Snapshot.Filesystem = "xfs"
	p.Snapshot.MemoryAvailableBytes, p.Snapshot.MemoryTotalBytes = 6<<30, 8<<30
	p.Snapshot.DiskAvailableBytes = 64 << 30
	if recovery {
		p.Config.RebootRecovery = &serviceinstall.RebootRecoveryConfig{
			StateDirectory: data + "/recovery-registry", AllowedParents: []string{data + "/release-n-runtime"},
		}
		p.RebootRecovery = &serviceinstall.RebootRecoveryPlan{Parents: make([]serviceinstall.InstallRecord, 1)}
		state, parent := &p.RebootRecovery.State, &p.RebootRecovery.Parents[0]
		state.Path, state.Mode, state.GID = p.Config.RebootRecovery.StateDirectory, 0700, 61002
		state.Device, state.Inode = p.Snapshot.DataDevice, 13
		state.BootID, state.FilesystemUUID = p.Snapshot.BootID, p.Snapshot.FilesystemUUID
		*parent = *state
		parent.Path, parent.Inode, parent.GID = p.Config.RebootRecovery.AllowedParents[0], 14, 0
	}
	p = serviceinstall.SealPlan(p)
	if err := serviceinstall.ValidatePlan(p); err != nil {
		t.Fatal(err)
	}
	a := Approval{4, p.Digest, strings.Repeat("b", 32)}

	unit := func(name, body string) Unit { return Unit{name, fmt.Sprintf("%x", sha256.Sum256([]byte(body))), true} }
	target := Target{
		MachineIDHash: sha, BootID: p.Snapshot.BootID, FilesystemUUID: p.Snapshot.FilesystemUUID, MountID: "42", DataDevice: 25, DataInode: 12,
		Node: unit("shapebox-node.service", p.NodeUnit), Helper: unit("shapebox-helper.service", p.HelperUnit),
		NodeID: a.NodeID, Binary: "/opt/shapebox-services/releases/" + sha + "/node-agent", AgentSHA256: sha,
		NodeConfig: "/run/credentials/shapebox-node.service/node.json", HelperConfig: "/etc/shapebox-services/helper.json",
		HostState: data + "/service-agent", BoundState: "/var/lib/shapebox-node",
	}
	m := Marker{target.HostState + "/revoked.json", a.NodeID, true, 61002, 61002, 0600, 25, 103}
	exit := func(pid int, at time.Duration) Exit {
		s := Sample{Complete: true, At: at, Active: "inactive", Sub: "dead", ExecPID: pid}
		e := Exit{Sample: s, Code: 1, Status: 77, Result: "success", Journal: Journal{Complete: true, Revoked: 1, Exits: 1, Exit77: 1}, Marker: m}
		for i := 0; i < 120; i++ {
			s.At += 250 * time.Millisecond
			if i == 10 {
				s.ExecPID = 0
			}
			e.Settle = append(e.Settle, s)
		}
		return e
	}
	o := Observation{Target: target, Watch: exit(100, time.Second), Before: Sample{Complete: true, At: 152 * time.Second, Active: "inactive", Sub: "dead"},
		HelperRunning: true, SingleStartSucceeded: true, BeforeMarker: m, StartedAt: 153 * time.Second, ExitedAt: 163 * time.Second, Start: exit(104, 163*time.Second)}
	if recovery {
		observed := RecoveryObservation{Pins: recoveryreview.Pins{StateInode: 13, ParentInode: 14}, WorkspaceInode: 15}
		o.WatchRecovery, o.BeforeRecovery, o.StartRecovery = observed, observed, observed
	}
	return a, p, o
}

func TestReview(t *testing.T) {
	for _, data := range []string{"/var/lib/shapebox", "/var/lib/agents-cloud"} {
		a, p, o := fixture(t, data)
		if err := Review(a, p, o); err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{"ExecStart=" + o.Target.Binary + " run --ensure-enrolled --config " + o.Target.NodeConfig,
			"BindPaths=" + o.Target.HostState + ":" + o.Target.BoundState, "SuccessExitStatus=77", "RestartPreventExitStatus=77"} {
			if !strings.Contains(p.NodeUnit, line+"\n") {
				t.Fatal("installer contract changed", line)
			}
		}
		if !strings.Contains(p.HelperUnit, "ExecStart="+o.Target.Binary+" helper --config "+o.Target.HelperConfig+"\n") {
			t.Fatal("helper contract changed")
		}
	}
}

func TestWatchJournalAndFailedPreStart(t *testing.T) {
	a, p, o := fixture(t, "/var/lib/shapebox")
	// The initial watch can include pre-revocation heartbeats and need
	// not have a systemd exit line. The one-shot start is stricter.
	o.Watch.Journal = Journal{Complete: true, Revoked: 1, Heartbeats: 3}
	o.Before.Active, o.Before.Sub = "failed", "failed"
	if err := Review(a, p, o); err != nil {
		t.Fatal(err)
	}
}

func TestRefusePlan(t *testing.T) {
	a, p, o := fixture(t, "/var/lib/shapebox")
	for _, bad := range []Approval{{3, p.Digest, a.NodeID}, {4, p.Agent.SHA256, a.NodeID}, {4, p.Digest, ""}} {
		if Review(bad, p, o) == nil {
			t.Fatal("accepted wrong approval")
		}
	}
	p.NodeUnit += "User=root\n"
	if Review(a, p, o) == nil {
		t.Fatal("accepted edited plan")
	}
	a, p, o = fixture(t, "/var/tmp/other")
	if Review(a, p, o) == nil {
		t.Fatal("unreviewed data mount")
	}
}

func TestRefuseObservation(t *testing.T) {
	for name, mutate := range map[string]func(*Observation){
		"machine":              func(o *Observation) { o.Target.MachineIDHash = "" },
		"boot":                 func(o *Observation) { o.Target.BootID = "" },
		"mount":                func(o *Observation) { o.Target.MountID = "1" },
		"inode":                func(o *Observation) { o.Target.DataInode++ },
		"node":                 func(o *Observation) { o.Target.NodeID = "other" },
		"legacy unit":          func(o *Observation) { o.Target.Node.Name = "agents-cloud-node.service" },
		"helper drift":         func(o *Observation) { o.Target.Helper.SHA256 = "" },
		"drop in":              func(o *Observation) { o.Target.Node.NoDropIns = false },
		"binary":               func(o *Observation) { o.Target.Binary = "/opt/shapebox-input/node-agent" },
		"config":               func(o *Observation) { o.Target.NodeConfig = "/etc/shapebox-input/node.json" },
		"state":                func(o *Observation) { o.Target.HostState = o.Target.BoundState },
		"exit lost":            func(o *Observation) { o.Watch.ExecPID = 0 },
		"restart at exit":      func(o *Observation) { o.Watch.Sub = "auto-restart" },
		"running in settle":    func(o *Observation) { o.Start.Settle[100].Sub = "running" },
		"restart before start": func(o *Observation) { o.Before.Active, o.Before.Sub = "failed", "auto-restart" },
		"unknown substate":     func(o *Observation) { o.Watch.Settle[119].Sub = "<unprintable>" },
		"wrong status":         func(o *Observation) { o.Start.Status = 1 },
		"failed":               func(o *Observation) { o.Watch.Result = "exit-code" },
		"restart after twenty": func(o *Observation) { o.Watch.Settle[100].Restarts++ },
		"final missing field":  func(o *Observation) { o.Start.Settle[119].Complete = false },
		"last read active":     func(o *Observation) { o.Watch.Settle[119].MainPID = 123 },
		"collected early":      func(o *Observation) { o.Start.Settle = o.Start.Settle[:119] },
		"gap":                  func(o *Observation) { o.Watch.Settle = o.Watch.Settle[4:] },
		"unordered":            func(o *Observation) { o.Start.Settle[40].At = o.Start.Settle[39].At },
		"absent":               func(o *Observation) { o.Watch.Settle = nil },
		"marker changed":       func(o *Observation) { o.Start.Marker.Inode++ },
		"before mismatch":      func(o *Observation) { o.BeforeMarker.NodeID = "wrong" },
		"public marker": func(o *Observation) {
			o.Watch.Marker.Mode = 0644
			o.BeforeMarker = o.Watch.Marker
			o.Start.Marker = o.Watch.Marker
		},
		"missing journal": func(o *Observation) { o.Watch.Journal.Complete = false },
		"no revocation":   func(o *Observation) { o.Watch.Journal.Revoked = 0 },
		"start limit":     func(o *Observation) { o.Start.Journal.StartLimit++ },
		"heartbeat":       func(o *Observation) { o.Start.Journal.Heartbeats++ },
		"duplicate":       func(o *Observation) { o.Start.Journal.Exits++ },
		"no 77":           func(o *Observation) { o.Start.Journal.Exit77 = 0 },
		"node alive":      func(o *Observation) { o.Before.MainPID = 100 },
		"helper stopped":  func(o *Observation) { o.HelperRunning = false },
		"no receipt":      func(o *Observation) { o.SingleStartSucceeded = false },
		"old pid":         func(o *Observation) { o.Start.ExecPID = o.Watch.ExecPID },
		"overlap":         func(o *Observation) { o.Before.At = 30 * time.Second },
		"slow":            func(o *Observation) { o.StartedAt -= time.Nanosecond },
		"negative":        func(o *Observation) { o.ExitedAt = o.StartedAt - 1 },
	} {
		t.Run(name, func(t *testing.T) {
			a, p, o := fixture(t, "/var/lib/shapebox")
			mutate(&o)
			if Review(a, p, o) == nil {
				t.Fatal("accepted invalid observation")
			}
		})
	}
}

func TestRestartContinuity(t *testing.T) {
	body, err := os.ReadFile("../../../packaging/systemd/shapebox-control-plane.service")
	if err != nil {
		t.Fatal(err)
	}
	releasePin := strings.Repeat("d", 64)
	cp := Unit{"shapebox-control-plane.service", fmt.Sprintf("%x", sha256.Sum256(body)), true}
	op := strings.Repeat("c", 32)
	a, p, o := fixture(t, "/var/lib/agents-cloud")
	helper, ok := serviceinstall.InstalledFileBytes(p, o.Target.HelperConfig)
	if !ok {
		t.Fatal("missing helper fixture")
	}
	sample := func(at time.Duration) RestartSnapshot {
		return RestartSnapshot{
			Complete: true, At: at, Target: o.Target, ControlPlaneUnit: cp,
			HelperConfigSHA256: fmt.Sprintf("%x", sha256.Sum256(helper)),
			ControlPlaneSHA256: releasePin, NodeConfigSHA256: strings.Repeat("e", 64),
			ControlPlane: RunningUnit{101, strings.Repeat("1", 32), 0},
			Node:         RunningUnit{102, strings.Repeat("2", 32), 0},
			Helper:       RunningUnit{103, strings.Repeat("3", 32), 0},
			Persistent:   []VMM{{104, 777, "/sys/fs/cgroup/system.slice/shapebox-helper.service/persistent/" + op}},
		}
	}
	type sequence [4]RestartSnapshot
	fresh := func() sequence {
		s := sequence{sample(time.Second), sample(3 * time.Second), sample(10 * time.Second), sample(12 * time.Second)}
		for i := 1; i < len(s); i++ {
			s[i].ControlPlane = RunningUnit{105, strings.Repeat("4", 32), 0}
		}
		s[3].Node = RunningUnit{106, strings.Repeat("5", 32), 0}
		return s
	}
	check := func(s sequence) error {
		return ReviewRestartContinuity(a, p, op, releasePin, s[0], s[1], s[2], s[3])
	}
	if err := check(fresh()); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*sequence){
		"unexpected workspace":       func(s *sequence) { s[0].WorkspaceInode = 15 },
		"unapproved recovery":        func(s *sequence) { s[0].Recovery = recoveryreview.Pins{StateInode: 13, ParentInode: 14} },
		"late recovery":              func(s *sequence) { s[3].Recovery.StateInode = 13 },
		"helper configuration drift": func(s *sequence) { s[1].HelperConfigSHA256 = strings.Repeat("f", 64) },
		"wrong helper throughout": func(s *sequence) {
			for i := range s {
				s[i].HelperConfigSHA256 = strings.Repeat("e", 64)
			}
		},
		"other release throughout": func(s *sequence) {
			for i := range s {
				s[i].ControlPlaneSHA256 = strings.Repeat("f", 64)
			}
		},
		"CP binary replaced at restart": func(s *sequence) {
			for i := 1; i < len(s); i++ {
				s[i].ControlPlaneSHA256 = strings.Repeat("f", 64)
			}
		},
		"node config replaced at restart":  func(s *sequence) { s[3].NodeConfigSHA256 = strings.Repeat("f", 64) },
		"node config drift before restart": func(s *sequence) { s[2].NodeConfigSHA256 = strings.Repeat("f", 64) },
		"reused old CP invocation":         func(s *sequence) { s[3].Node.InvocationID = s[0].ControlPlane.InvocationID },
		"missing process start": func(s *sequence) {
			for i := range s {
				s[i].Persistent[0].StartTicks = 0
			}
		},
		"wrong helper unit":           func(s *sequence) { s[0].Target.Helper.Name = "agents-cloud-helper.service" },
		"legacy control plane":        func(s *sequence) { s[1].ControlPlaneUnit.Name = "agents-cloud-control-plane.service" },
		"missing snapshot":            func(s *sequence) { s[0].Complete = false },
		"wrong boot":                  func(s *sequence) { s[2].Target.BootID = "another" },
		"unordered reads":             func(s *sequence) { s[2].At = s[1].At },
		"drop in":                     func(s *sequence) { s[3].ControlPlaneUnit.NoDropIns = false },
		"duplicate PID":               func(s *sequence) { s[2].Helper.PID = s[2].Node.PID },
		"duplicate invocation":        func(s *sequence) { s[2].Helper.InvocationID = s[2].Node.InvocationID },
		"missing invocation":          func(s *sequence) { s[1].ControlPlane.InvocationID = "" },
		"unchanged CP PID":            func(s *sequence) { s[1].ControlPlane.PID = s[0].ControlPlane.PID },
		"unchanged node invocation":   func(s *sequence) { s[3].Node.InvocationID = s[2].Node.InvocationID },
		"automatic restart":           func(s *sequence) { s[1].ControlPlane.Restarts = 1 },
		"helper interruption":         func(s *sequence) { s[3].Helper.PID = 303 },
		"node changed early":          func(s *sequence) { s[1].Node.PID = 301 },
		"control plane changed again": func(s *sequence) { s[3].ControlPlane.PID = 201 },
		"no VM":                       func(s *sequence) { s[0].Persistent = nil },
		"extra VM":                    func(s *sequence) { s[1].Persistent = append(s[1].Persistent, s[1].Persistent[0]) },
		"PID reuse":                   func(s *sequence) { s[3].Persistent[0].StartTicks++ },
		"wrong leaf":                  func(s *sequence) { s[0].Persistent[0].Cgroup += "1" },
		"legacy helper path": func(s *sequence) {
			for i := range s {
				s[i].Persistent[0].Cgroup = "/sys/fs/cgroup/system.slice/agents-cloud-helper.service/persistent/" + op
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := fresh()
			mutate(&s)
			if check(s) == nil {
				t.Fatal("accepted inconsistent restart observations")
			}
		})
	}
}

func TestRevocationRecovery(t *testing.T) {
	pins := recoveryreview.Pins{StateInode: 13, ParentInode: 14}
	for _, data := range []string{"/var/lib/shapebox", "/var/lib/agents-cloud"} {
		a, p, o := revocationFixture(t, data, true)
		if err := ReviewWithRecovery(a, p, o, pins); err != nil {
			t.Fatal(err)
		}
		b, basic, plain := fixture(t, data)
		if Review(a, p, plain) == nil || ReviewWithRecovery(b, basic, o, pins) == nil {
			t.Fatal("accepted a different plan profile")
		}
		if Review(b, basic, o) == nil {
			t.Fatal("basic review ignored recovery evidence")
		}
		if ReviewWithRecovery(a, p, o, recoveryreview.Pins{}) == nil {
			t.Fatal("missing approval")
		}
	}
}

func TestRefuseRevocationRecovery(t *testing.T) {
	for name, change := range map[string]func(*Observation){
		"missing watch":                 func(o *Observation) { o.WatchRecovery = RecoveryObservation{} },
		"parent changed before start":   func(o *Observation) { o.BeforeRecovery.Pins.ParentInode++ },
		"registry changed after start":  func(o *Observation) { o.StartRecovery.Pins.StateInode = 18 },
		"workspace changed after start": func(o *Observation) { o.StartRecovery.WorkspaceInode++ },
		"missing last sample":           func(o *Observation) { o.Start.Settle[119].Complete = false },
		"missing receipt":               func(o *Observation) { o.SingleStartSucceeded = false },
		"wrong marker":                  func(o *Observation) { o.BeforeMarker.Inode++ },
	} {
		t.Run(name, func(t *testing.T) {
			a, p, o := revocationFixture(t, "/var/lib/shapebox", true)
			change(&o)
			if ReviewWithRecovery(a, p, o, recoveryreview.Pins{StateInode: 13, ParentInode: 14}) == nil {
				t.Fatal("accepted invalid recovery observation")
			}
		})
	}
	a, p, o := revocationFixture(t, "/var/lib/shapebox", true)
	pins := recoveryreview.Pins{StateInode: 13, ParentInode: 14}
	for _, ino := range []uint64{0, o.Target.DataInode, pins.StateInode, pins.ParentInode, o.Watch.Marker.Inode} {
		bad := o
		bad.WatchRecovery.WorkspaceInode = ino
		bad.BeforeRecovery, bad.StartRecovery = bad.WatchRecovery, bad.WatchRecovery
		if ReviewWithRecovery(a, p, bad, pins) == nil {
			t.Fatalf("accepted workspace inode %d", ino)
		}
	}
	for _, ino := range []uint64{pins.StateInode, pins.ParentInode} {
		bad := o
		bad.Watch.Marker.Inode = ino
		bad.BeforeMarker, bad.Start.Marker = bad.Watch.Marker, bad.Watch.Marker
		if ReviewWithRecovery(a, p, bad, pins) == nil {
			t.Fatalf("accepted marker inode %d", ino)
		}
	}
	wrong := recoveryreview.Pins{StateInode: 17, ParentInode: 18}
	o.WatchRecovery.Pins = wrong
	o.BeforeRecovery, o.StartRecovery = o.WatchRecovery, o.WatchRecovery
	if ReviewWithRecovery(a, p, o, pins) == nil || ReviewWithRecovery(a, p, o, wrong) == nil {
		t.Fatal("accepted observations contradicting approval or sealed plan")
	}
}
