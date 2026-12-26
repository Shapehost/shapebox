package hostruntime

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestStoppedStackProjection(t *testing.T) {
	full := upgradeFactGeneration()
	before := full.SHA256()
	digest := full.StoppedStackSHA256()
	partial := full
	partial.ResourceEnvelope = nil
	if digest == "" || digest == before || digest == partial.SHA256() || digest != stoppedStackDigest(partial) ||
		full.SHA256() != before || stoppedStackDigest(full) != "" || partial.StoppedStackSHA256() != "" {
		t.Fatal("stack projection must be distinct, omit only the envelope and preserve the original")
	}
	drift := upgradeFactGeneration()
	drift.ResourceEnvelope.HostTotalBytes++
	if drift.StoppedStackSHA256() != digest || drift.SHA256() == before {
		t.Fatal("running envelope must be checked separately")
	}
	for name, change := range map[string]func(*HostGeneration){
		"inode":     func(g *HostGeneration) { g.CgroupInode++ },
		"policy":    func(g *HostGeneration) { g.PreflightPolicySHA256 = strings.Repeat("b", 64) },
		"artifacts": func(g *HostGeneration) { g.Artifacts.Kernel = strings.Repeat("b", 64) },
		"profile":   func(g *HostGeneration) { g.ProfileSHA256 = strings.Repeat("b", 64) },
		"boot":      func(g *HostGeneration) { g.BootID = "11234567-89ab-cdef-0123-456789abcdef" },
	} {
		g := upgradeFactGeneration()
		change(&g)
		if got := g.StoppedStackSHA256(); got == "" || got == digest {
			t.Errorf("%s drift not bound", name)
		}
	}
	for name, change := range map[string]func(*HostGeneration){
		"missing delegation": func(g *HostGeneration) { g.CgroupDevice, g.CgroupInode = 0, 0 },
		"missing policy":     func(g *HostGeneration) { g.PreflightPolicySHA256 = "" },
		"missing artifacts":  func(g *HostGeneration) { g.Artifacts = nil },
		"split executable":   func(g *HostGeneration) { g.ResourceEnvelope.NodeExecutableSHA256 = strings.Repeat("b", 64) },
	} {
		g := upgradeFactGeneration()
		change(&g)
		if g.StoppedStackSHA256() != "" {
			t.Errorf("accepted %s", name)
		}
	}
	s := StoppedStackObservation{Version: 1, Scope: stoppedStackScope, SHA256: digest}
	b, err := json.Marshal(s)
	var got GenerationObservation
	if !s.Valid() || err != nil || json.Unmarshal(b, &got) != nil || got.Valid() {
		t.Fatal("partial observation must not be usable as a generation")
	}
}

func TestStoppedStackRequiresFreshPolicyAndArtifacts(t *testing.T) {
	e := envelopeFixture()
	policy := func(context.Context, string) (string, error) {
		t.Fatal("observer called before validating artifacts")
		return "", nil
	}
	for _, ctx := range []context.Context{t.Context(), WithResourceEnvelope(t.Context(), e.Policy, e.Fleet, e.QualificationReserve)} {
		for _, observer := range []PolicyObserver{nil, policy} {
			if got, err := ObserveStoppedStackWithPolicy(ctx, Profile{}, observer); err == nil || got != (StoppedStackObservation{}) {
				t.Fatal("invalid observation returned evidence")
			}
		}
	}
}
