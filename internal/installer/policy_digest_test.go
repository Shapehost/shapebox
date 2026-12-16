package installer

import (
	"reflect"
	"strings"
	"testing"
)

const (
	digestHelperA = "c0ec99dca9543d5db1d1d6f96e9e6c713aa417a1f5def5518ea27f59416de38f"
	digestHelperB = "cc3de14f254317a8b78717aef11a3df4afbcfd62d3bcf3d026113b152571582e"
	digestForeign = "1111111111111111111111111111111111111111111111111111111111111111"
	digestOther   = "2222222222222222222222222222222222222222222222222222222222222222"
)

// digestFixture is a passed preflight whose config pins node to the given
// artifact (plus one unrelated pin), with the observations Observe records.
func digestFixture(node Artifact) (Config, Snapshot) {
	other := Artifact{Kind: "firecracker", Path: "/opt/firecracker/firecracker", SHA256: digestOther}
	c := Config{DataDir: "/var/lib/shapebox/runtime", Artifacts: []Artifact{other, node}, MinMemoryBytes: 1 << 30, MinDiskBytes: 4 << 30, NodeConfigFile: "/etc/shapebox-services/node.json"}
	s := Snapshot{Status: "PreflightPassed", ClockSynchronized: true, Systemd: true, KVMAccessible: true, CPUVirtualization: true, Filesystem: "xfs", MachineIDHash: strings.Repeat("7", 64), MountID: "62", DataDevice: 1793, DataInode: 128, DataDir: c.DataDir, MemoryAvailableBytes: 8 << 30, DiskAvailableBytes: 64 << 30, CgroupControllers: []string{"cpu", "memory", "pids"}, OSID: "ubuntu", OSVersion: "24.04", Architecture: "amd64", Kernel: "6.8.0-88-generic"}
	for _, a := range c.Artifacts {
		s.Artifacts = append(s.Artifacts, ArtifactObservation{Kind: a.Kind, Path: a.Path, SHA256: a.SHA256, SizeBytes: 1})
	}
	return c, s
}

func selfPin(h string) Artifact {
	return Artifact{Kind: "node-agent", Path: SelfNodeAgentPath(h), SHA256: h}
}

func mustDigest(t *testing.T, node Artifact, helper string) string {
	t.Helper()
	c, s := digestFixture(node)
	d, err := PreflightPolicyDigest(c, s, helper)
	if err != nil || !validDigest(d) {
		t.Fatalf("digest of %+v under %s: %q %v", node, helper[:8], d, err)
	}
	return d
}

func TestPreflightPolicyDigestSelfPinIsRelativeToRunningHelper(t *testing.T) {
	if SelfNodeAgentPath(digestHelperA) != "/opt/shapebox-services/releases/"+digestHelperA+"/node-agent" {
		t.Fatal("self path is not the service release path", SelfNodeAgentPath(digestHelperA))
	}
	selfA := mustDigest(t, selfPin(digestHelperA), digestHelperA)
	selfB := mustDigest(t, selfPin(digestHelperB), digestHelperB)
	if selfA != selfB {
		t.Fatal("a self re-pin A->B changed the digest", selfA, selfB)
	}
	// A config without a node-agent pin does not depend on the helper at all.
	none := func(helper string) string {
		c, s := digestFixture(selfPin(digestHelperA))
		c.Artifacts, s.Artifacts = c.Artifacts[:1], s.Artifacts[:1]
		d, err := PreflightPolicyDigest(c, s, helper)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	if none(digestHelperA) != none(digestHelperB) || none(digestHelperA) == selfA {
		t.Fatal("no-pin digest depends on the helper or equals the self digest")
	}
}

// Every pin that is not exactly the running helper's release is hashed
// literally: it differs from the self digest, and from every other literal pin.
func TestPreflightPolicyDigestNonSelfPinsStillChangeTheDigest(t *testing.T) {
	self := mustDigest(t, selfPin(digestHelperB), digestHelperB)
	cases := map[string]struct {
		pin    Artifact
		helper string
	}{
		"stale (source pin kept after a handoff to B)": {selfPin(digestHelperA), digestHelperB},
		"foreign release":                             {selfPin(digestForeign), digestHelperB},
		"self digest under another release root":      {Artifact{Kind: "node-agent", Path: "/opt/shapebox-node/releases/" + digestHelperB + "/node-agent", SHA256: digestHelperB}, digestHelperB},
		"self digest under another file name":         {Artifact{Kind: "node-agent", Path: "/opt/shapebox-services/releases/" + digestHelperB + "/node-agent.bin", SHA256: digestHelperB}, digestHelperB},
		"self digest under another release directory": {Artifact{Kind: "node-agent", Path: SelfNodeAgentPath(digestForeign), SHA256: digestHelperB}, digestHelperB},
		"self path with another digest":               {Artifact{Kind: "node-agent", Path: SelfNodeAgentPath(digestHelperB), SHA256: digestForeign}, digestHelperB},
		"self path not canonical (double slash)":      {Artifact{Kind: "node-agent", Path: "/opt/shapebox-services//releases/" + digestHelperB + "/node-agent", SHA256: digestHelperB}, digestHelperB},
		"self path not canonical (dot segment)":       {Artifact{Kind: "node-agent", Path: "/opt/shapebox-services/releases/./" + digestHelperB + "/node-agent", SHA256: digestHelperB}, digestHelperB},
		"self path with a trailing slash":             {Artifact{Kind: "node-agent", Path: SelfNodeAgentPath(digestHelperB) + "/", SHA256: digestHelperB}, digestHelperB},
		"other kind spelled like node-agent":          {Artifact{Kind: "Node-Agent", Path: SelfNodeAgentPath(digestHelperB), SHA256: digestHelperB}, digestHelperB},
		"self path with an uppercase digest":          {Artifact{Kind: "node-agent", Path: SelfNodeAgentPath(digestHelperB), SHA256: strings.ToUpper(digestHelperB)}, digestHelperB},
	}
	seen := map[string]string{self: "self"}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			d := mustDigest(t, tc.pin, tc.helper)
			if d == self {
				t.Fatal("a non-self pin hashed as the self marker")
			}
			if prior, ok := seen[d]; ok {
				t.Fatalf("literal pins collide with %q", prior)
			}
			seen[d] = name
		})
	}
	// The literal pin binds its own value under any helper.
	if mustDigest(t, selfPin(digestForeign), digestHelperA) != mustDigest(t, selfPin(digestForeign), digestHelperB) {
		t.Fatal("a literal foreign pin depends on the running helper")
	}
	if mustDigest(t, selfPin(digestHelperA), digestHelperB) == mustDigest(t, selfPin(digestForeign), digestHelperB) {
		t.Fatal("two different literal pins share a digest")
	}
}

func TestPreflightPolicyDigestStillBindsEveryOtherInput(t *testing.T) {
	base := mustDigest(t, selfPin(digestHelperA), digestHelperA)
	changes := map[string]func(*Config, *Snapshot){
		"other artifact pin": func(c *Config, s *Snapshot) {
			c.Artifacts[0].SHA256 = digestForeign
			s.Artifacts[0].SHA256 = digestForeign
		},
		"node config file": func(c *Config, _ *Snapshot) { c.NodeConfigFile = "/etc/other.json" },
		"disk floor":       func(c *Config, _ *Snapshot) { c.MinDiskBytes++ },
		"memory floor":     func(c *Config, _ *Snapshot) { c.MinMemoryBytes++ },
		"enable service":   func(c *Config, _ *Snapshot) { c.EnableService = true },
		"artifact order":   func(c *Config, s *Snapshot) { c.Artifacts[0], c.Artifacts[1] = c.Artifacts[1], c.Artifacts[0] },
		"machine":          func(_ *Config, s *Snapshot) { s.MachineIDHash = strings.Repeat("8", 64) },
		"kernel":           func(_ *Config, s *Snapshot) { s.Kernel += "-1" },
		"mount":            func(_ *Config, s *Snapshot) { s.MountID = "63" },
		"data device":      func(_ *Config, s *Snapshot) { s.DataDevice++ },
		"data inode":       func(_ *Config, s *Snapshot) { s.DataInode++ },
		"controllers":      func(_ *Config, s *Snapshot) { s.CgroupControllers = append(s.CgroupControllers, "io") },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			c, s := digestFixture(selfPin(digestHelperA))
			change(&c, &s)
			d, err := PreflightPolicyDigest(c, s, digestHelperA)
			if err != nil || d == base {
				t.Fatal("input not bound", err)
			}
		})
	}
	c, s := digestFixture(selfPin(digestHelperA))
	s.MemoryAvailableBytes++
	s.DiskAvailableBytes++
	s.CgroupControllers = []string{"pids", "memory", "cpu"}
	if d, err := PreflightPolicyDigest(c, s, digestHelperA); err != nil || d != base {
		t.Fatal("volatile observation changed the digest", err)
	}
}

func TestPreflightPolicyDigestFailsClosedOnAmbiguity(t *testing.T) {
	cases := map[string]struct {
		helper string
		change func(*Config, *Snapshot)
	}{
		"missing helper digest":    {"", nil},
		"uppercase helper digest":  {strings.ToUpper(digestHelperA), nil},
		"short helper digest":      {digestHelperA[:63], nil},
		"non-hex helper digest":    {strings.Repeat("g", 64), nil},
		"two node-agent artifacts": {digestHelperA, func(c *Config, s *Snapshot) { c.Artifacts[0].Kind = "node-agent" }},
		"two literal node-agent pins": {digestHelperA, func(c *Config, s *Snapshot) {
			c.Artifacts[0].Kind = "node-agent"
			c.Artifacts[1].SHA256 = digestForeign
		}},
		"self pin not observed":        {digestHelperA, func(_ *Config, s *Snapshot) { s.Artifacts = s.Artifacts[:1] }},
		"self pin observed twice":      {digestHelperA, func(_ *Config, s *Snapshot) { s.Artifacts = append(s.Artifacts, s.Artifacts[1]) }},
		"self pin observed elsewhere":  {digestHelperA, func(_ *Config, s *Snapshot) { s.Artifacts[1].Path = SelfNodeAgentPath(digestForeign) }},
		"self pin observed other hash": {digestHelperA, func(_ *Config, s *Snapshot) { s.Artifacts[1].SHA256 = digestForeign }},
		"no observations at all":       {digestHelperA, func(_ *Config, s *Snapshot) { s.Artifacts = nil }},
		"self pin plus a node-agent observation elsewhere": {digestHelperA, func(_ *Config, s *Snapshot) {
			s.Artifacts = append(s.Artifacts, ArtifactObservation{Kind: "node-agent", Path: SelfNodeAgentPath(digestForeign), SHA256: digestForeign, SizeBytes: 1})
		}},
		"reboot marked informational": {digestHelperA, func(_ *Config, s *Snapshot) {
			s.Findings = []Finding{{Code: "kernel.reboot_required", Status: "Observed"}}
		}},
		"unverified reboot marked informational": {digestHelperA, func(_ *Config, s *Snapshot) {
			s.Findings = []Finding{{Code: "kernel.reboot_unverified", Status: "Observed"}}
		}},
		"blocked artifact finding": {digestHelperA, func(_ *Config, s *Snapshot) { s.Findings = []Finding{{Code: "artifact.node-agent", Status: "Blocked"}} }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c, s := digestFixture(selfPin(digestHelperA))
			if tc.change != nil {
				tc.change(&c, &s)
			}
			if d, err := PreflightPolicyDigest(c, s, tc.helper); err == nil || d != "" {
				t.Fatalf("ambiguous input produced digest %q", d)
			}
		})
	}
}

func TestPreflightPolicyDigestDoesNotRewriteItsInput(t *testing.T) {
	c, s := digestFixture(selfPin(digestHelperA))
	before := append([]Artifact(nil), c.Artifacts...)
	if _, err := PreflightPolicyDigest(c, s, digestHelperA); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(before, c.Artifacts) {
		t.Fatal("digest rewrote the caller's artifacts", c.Artifacts)
	}
}
