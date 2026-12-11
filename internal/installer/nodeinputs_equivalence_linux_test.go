//go:build linux

package installer

import (
	"context"
	"testing"
)

// Transitional (INS-44): PinNodeInputs, which replaces BuildApplyPlan in
// serviceinstall.BuildPlan, returns exactly the fields of the apply plan that
// split-service plans read, so their plans and digests do not change. Removed
// with BuildApplyPlan in the next commit.
func TestPinNodeInputsEqualsApplyPlanFields(t *testing.T) {
	c, s, _ := nodeInputsFixture(t)
	in, e := PinNodeInputs(context.Background(), c, s)
	if e != nil {
		t.Fatal(e)
	}
	p, e := BuildApplyPlan(context.Background(), c, s)
	if e != nil {
		t.Fatal(e)
	}
	if !equalConfig(in.Config, p.Config) || in.Agent != p.Agent || in.NodeConfigSource != p.NodeConfigSource || in.NodeConfigSHA256 != p.NodeConfigSHA256 || in.ServerCA != p.ServerCA || in.NodeCA != p.NodeCA {
		t.Fatalf("PinNodeInputs %+v differs from BuildApplyPlan %+v", in, p)
	}
	for name, mutate := range map[string]func(*Config, *Snapshot){
		"blocked":   func(_ *Config, s *Snapshot) { s.Status = "Blocked" },
		"no config": func(c *Config, _ *Snapshot) { c.NodeConfigFile = "" },
		"unsafe":    func(c *Config, s *Snapshot) { c.DataDir = "/var/lib/a b"; s.DataDir = c.DataDir },
		"no agent":  func(c *Config, s *Snapshot) { c.Artifacts[0].Kind = "x"; s.Artifacts[0].Kind = "x" },
	} {
		c, s, _ := nodeInputsFixture(t)
		mutate(&c, &s)
		_, e1 := PinNodeInputs(context.Background(), c, s)
		_, e2 := BuildApplyPlan(context.Background(), c, s)
		if e1 == nil || e2 == nil || e1.Error() != e2.Error() {
			t.Errorf("%s: PinNodeInputs %v, BuildApplyPlan %v", name, e1, e2)
		}
	}
}

func equalConfig(a, b Config) bool {
	if a.EnableService != b.EnableService || a.DataDir != b.DataDir || a.MinMemoryBytes != b.MinMemoryBytes || a.MinDiskBytes != b.MinDiskBytes || a.NodeConfigFile != b.NodeConfigFile || len(a.Artifacts) != len(b.Artifacts) {
		return false
	}
	for i := range a.Artifacts {
		if a.Artifacts[i] != b.Artifacts[i] {
			return false
		}
	}
	return true
}
