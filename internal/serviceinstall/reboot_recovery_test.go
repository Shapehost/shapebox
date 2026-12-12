package serviceinstall

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
)

func recoveryInstallFixture() Plan {
	p := fixturePlan()
	p.Config.Runtime = &RuntimeConfig{TrustFile: "/etc/source/trust.json", Capacity: hostruntime.FleetLimits{UIDBase: 65536, GIDBase: 65536, VCPUs: 2, MemoryMiB: 1536, DiskMiB: 3072}}
	p.RuntimeTrust = &Pin{p.Config.Runtime.TrustFile, strings.Repeat("b", 64)}
	p.SmokeProfile = &Pin{"/etc/source/profile.json", strings.Repeat("c", 64)}
	p.Config.SmokeProfileFile = p.SmokeProfile.Path
	p.Config.RebootRecovery = &RebootRecoveryConfig{StateDirectory: "/var/lib/recovery", AllowedParents: []string{"/var/lib/retained"}}
	p.RebootRecovery = &RebootRecoveryPlan{State: record{Path: "/var/lib/recovery", Mode: 0700, Device: 1, Inode: 2, UID: 0, GID: GID}, Parents: []record{{Path: "/var/lib/retained", Mode: 0700, Device: 1, Inode: 3, UID: 0, GID: 0}}}
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	return p
}
func TestRebootRecoveryInstallRequiresExplicitPinnedBoundaries(t *testing.T) {
	p := recoveryInstallFixture()
	if e := ValidatePlan(p); e != nil {
		t.Fatal(e)
	}
	for _, mutate := range []func(*Plan){
		func(p *Plan) { p.Config.Runtime = nil },
		func(p *Plan) {
			p.RebootRecovery.Parents[0].Device = p.RebootRecovery.State.Device
			p.RebootRecovery.Parents[0].Inode = p.RebootRecovery.State.Inode
		},
		func(p *Plan) { p.RebootRecovery = nil },
		func(p *Plan) { p.RebootRecovery.State.GID = 0 },
		func(p *Plan) { p.RebootRecovery.State.Mode = 0750 },
		func(p *Plan) { p.RebootRecovery.Parents[0].Mode = 0770 },
		func(p *Plan) { p.RebootRecovery.Parents[0].Inode = 0 },
		func(p *Plan) { p.Config.RebootRecovery.AllowedParents = []string{"/var/lib"} },
		func(p *Plan) { p.Config.RebootRecovery.AllowedParents = []string{"/"} },
		func(p *Plan) { p.Config.RebootRecovery.StateDirectory = "/var/lib/retained/state" },
	} {
		p := recoveryInstallFixture()
		mutate(&p)
		p.ProposedActions = actions(p)
		p.Digest = planHash(p)
		if ValidatePlan(p) == nil {
			t.Fatal("unsafe recovery plan accepted")
		}
	}
	legacy := generatedHelperConfig(fixturePlan())
	if _, ok := legacy["reboot_recovery"]; ok {
		t.Fatal("legacy installer enabled recovery")
	}
	raw, e := json.Marshal(generatedHelperConfig(recoveryInstallFixture()))
	if e != nil {
		t.Fatal(e)
	}
	var generated struct {
		Recovery *struct {
			StateDirectory string                     `json:"state_directory"`
			Identity       hostruntime.ObjectIdentity `json:"state_directory_identity"`
		} `json:"reboot_recovery"`
	}
	if e = json.Unmarshal(raw, &generated); e != nil || generated.Recovery == nil || generated.Recovery.StateDirectory != "/var/lib/recovery" || generated.Recovery.Identity != (hostruntime.ObjectIdentity{Device: 1, Inode: 2}) {
		t.Fatal("missing explicit generated policy", e)
	}
}

func TestRebootRecoveryInstallRejectsNonadjacentParentOverlap(t *testing.T) {
	c := &RebootRecoveryConfig{StateDirectory: "/registry", AllowedParents: []string{"/retained/a", "/retained/a-else", "/retained/a/child"}}
	if recoveryPathsValid(c) {
		t.Fatal("nonadjacent overlapping parent passed")
	}
	c.AllowedParents = []string{"/retained/a", "/retained/a-else", "/retained/b"}
	if !recoveryPathsValid(c) {
		t.Fatal("disjoint lexical siblings refused")
	}
	p := recoveryInstallFixture()
	p.Config.RebootRecovery.AllowedParents = []string{"/var/lib/a", "/var/lib/b"}
	parent := p.RebootRecovery.Parents[0]
	parent.Path = "/var/lib/a"
	alias := parent
	alias.Path = "/var/lib/b"
	p.RebootRecovery.Parents = []record{parent, alias}
	if validateRebootRecoveryPlan(p) == nil {
		t.Fatal("same-inode distinct parents accepted")
	}
}

func TestRecoveryHelperBindsRegistryFilesystem(t *testing.T) {
	p := recoveryInstallFixture()
	p.RebootRecovery.State.BootID = hiBootA
	p.RebootRecovery.State.FilesystemUUID = hiUUIDA
	r := generatedHelperConfig(p)["reboot_recovery"].(map[string]any)
	if r["state_directory_boot_id"] != hiBootA || r["state_directory_filesystem_uuid"] != hiUUIDA {
		t.Fatal("missing registry binding")
	}
	p.RebootRecovery.State.BootID = ""
	if validateRebootRecoveryPlan(p) == nil {
		t.Fatal("partial registry binding accepted")
	}
}
