package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/installer"
	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/scripts/lab/internal/recoveryreview"
)

func reviewFixture(t *testing.T) (serviceinstall.Plan, request) {
	t.Helper()
	const data = "/var/lib/shapebox"
	pins := map[string]string{}
	pin := func(file, key string) serviceinstall.Pin {
		h := strings.Repeat(string(rune('a'+len(pins))), 64)
		pins[key+"_sha256"] = h
		return serviceinstall.Pin{Path: "/etc/shapebox-input/" + file, SHA256: h}
	}
	smoke, trust := pin("smoke-profile.json", "smoke_profile"), pin("runtime-trust.json", "runtime_trust")
	a := installer.Artifact{Kind: "node-agent", Path: "/opt/shapebox-input/node-agent", SHA256: strings.Repeat("1", 64)}
	now := time.Unix(1700000000, 0).UTC()
	s := installer.Snapshot{Status: "PreflightPassed", ObservedAt: now, DataDir: data, MachineIDHash: strings.Repeat("2", 64),
		MemoryAvailableBytes: 1024, MemoryTotalBytes: 2048, DiskAvailableBytes: 1024,
		Filesystem: "xfs", MountID: "42", DataDevice: 11, DataInode: 12,
		BootID: "11111111-1111-1111-1111-111111111111", FilesystemUUID: "22222222-2222-2222-2222-222222222222",
		Artifacts: []installer.ArtifactObservation{{Kind: a.Kind, Path: a.Path, SHA256: a.SHA256, SizeBytes: 10}}}
	p := serviceinstall.Plan{Version: 1, CreatedAt: now, Snapshot: s, Agent: a, AutomaticQualification: true,
		Account:      serviceinstall.Account{Name: "shapebox", UID: 61002, GID: 61002, Home: "/nonexistent", Shell: "/usr/sbin/nologin"},
		SmokeProfile: &smoke, RuntimeTrust: &trust, NodeConfig: pin("node.json", "node"), HelperPreflight: pin("preflight.json", "preflight"),
		ServerCA: pin("server-ca.pem", "server_ca"), NodeCA: pin("node-ca.pem", "node_ca")}
	p.Config = serviceinstall.Config{
		Installer:           installer.Config{EnableService: true, DataDir: data, Artifacts: []installer.Artifact{a}, MinMemoryBytes: 1, MinDiskBytes: 1, NodeConfigFile: p.NodeConfig.Path},
		HelperPreflightFile: p.HelperPreflight.Path, SmokeProfileFile: smoke.Path,
		Runtime:        &serviceinstall.RuntimeConfig{TrustFile: trust.Path, Capacity: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}},
		RebootRecovery: &serviceinstall.RebootRecoveryConfig{StateDirectory: data + "/recovery-registry", AllowedParents: []string{data + "/release-n-runtime"}}}
	p.RebootRecovery = &serviceinstall.RebootRecoveryPlan{Parents: make([]serviceinstall.InstallRecord, 1)}
	state, parent := &p.RebootRecovery.State, &p.RebootRecovery.Parents[0]
	state.Path, state.Mode, state.Device, state.Inode, state.GID = p.Config.RebootRecovery.StateDirectory, 0700, s.DataDevice, 13, 61002
	state.BootID, state.FilesystemUUID = s.BootID, s.FilesystemUUID
	*parent = *state
	parent.Path, parent.Inode, parent.GID = p.Config.RebootRecovery.AllowedParents[0], 14, 0
	return p, request{Snapshot: s, Pins: pins, Recovery: &recoveryreview.Pins{StateInode: 13, ParentInode: 14}}
}

func checkReview(t *testing.T, p serviceinstall.Plan, r request, accept bool) {
	t.Helper()
	p = serviceinstall.SealPlan(p)
	if err := serviceinstall.ValidatePlan(p); err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	r.Plan, r.Config = append(raw, '\n'), p.Config
	want := ""
	if accept {
		want = p.Digest
	}
	if got := verify(r); got != want {
		t.Fatalf("review returned %q, want %q", got, want)
	}
}

func TestCanonicalPlanEncoding(t *testing.T) {
	p, r := reviewFixture(t)
	p = serviceinstall.SealPlan(p)
	r.Config = p.Config
	pretty, err := json.MarshalIndent(p, "", "  ")
	if err != nil || len(pretty) >= 16384 {
		t.Fatal("unexpected fixture size", err)
	}
	for _, compact := range []bool{false, true} {
		want := ""
		if compact {
			p.Snapshot.Kernel += strings.Repeat("x", 16384-len(pretty))
			p = serviceinstall.SealPlan(p)
			r.Snapshot = p.Snapshot
			want = p.Digest
		}
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		r.Plan = append(raw, '\n')
		if got := verify(r); got != want {
			t.Fatalf("compact required=%t, got %q, want %q", compact, got, want)
		}
		r.Plan = append(r.Plan, ' ')
		if verify(r) != "" {
			t.Fatal("accepted reformatted plan")
		}
	}
}

func TestRecoveryOptIn(t *testing.T) {
	p, r := reviewFixture(t)
	checkReview(t, p, r, true)
	without := r
	without.Recovery = nil
	checkReview(t, p, without, false)
	p.Config.RebootRecovery = nil
	p.RebootRecovery = nil
	checkReview(t, p, r, false)
	checkReview(t, p, without, true)
}

func TestRecoveryRejectsResealedDrift(t *testing.T) {
	for _, change := range []string{"registry path", "parent path", "parent mode", "parent group", "registry inode", "parent inode", "data alias", "registry alias", "wrong UUID", "extra parent", "state device", "parent device", "boot", "filesystem", "legacy stamps", "non-XFS"} {
		t.Run(change, func(t *testing.T) {
			p, r := reviewFixture(t)
			state, parent := &p.RebootRecovery.State, &p.RebootRecovery.Parents[0]
			switch change {
			case "registry path":
				state.Path += "-other"
				p.Config.RebootRecovery.StateDirectory = state.Path
			case "parent path":
				parent.Path += "-other"
				p.Config.RebootRecovery.AllowedParents[0] = parent.Path
			case "parent mode":
				parent.Mode = 0755
			case "parent group":
				parent.GID = 61002
			case "registry inode":
				state.Inode = 17
			case "parent inode":
				parent.Inode = 17
			case "data alias":
				parent.Inode = p.Snapshot.DataInode
				r.Recovery.ParentInode = parent.Inode
			case "registry alias":
				state.Inode = p.Snapshot.DataInode
				r.Recovery.StateInode = state.Inode
			case "wrong UUID":
				state.FilesystemUUID = p.Snapshot.BootID
				parent.Stamp = state.Stamp
			case "extra parent":
				extra := *parent
				extra.Inode++
				extra.Path += "-other"
				p.Config.RebootRecovery.AllowedParents = append(p.Config.RebootRecovery.AllowedParents, extra.Path)
				p.RebootRecovery.Parents = append(p.RebootRecovery.Parents, extra)
			case "state device":
				state.Device++
			case "parent device":
				parent.Device++
			case "boot":
				state.BootID = p.Snapshot.FilesystemUUID
				parent.Stamp = state.Stamp
			case "filesystem":
				parent.FilesystemUUID = p.Snapshot.BootID
			case "legacy stamps":
				state.BootID, state.FilesystemUUID = "", ""
				parent.Stamp = state.Stamp
			case "non-XFS":
				p.Snapshot.Filesystem = "ext4"
				r.Snapshot = p.Snapshot
			}
			checkReview(t, p, r, false)
		})
	}
}
