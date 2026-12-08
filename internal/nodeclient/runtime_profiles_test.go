package nodeclient

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"strings"
	"testing"
)

func TestRuntimeProfileCapabilityReplacementClearsMissingOrFailedProbe(t *testing.T) {
	caps := map[string]any{}
	g := testQualificationObservation()
	g.RuntimeProfiles = []string{strings.Repeat("a", 64)}
	copyRuntimeProfiles(caps, g)
	if caps["runtime_profiles_generation_sha256"] != g.SHA256 {
		t.Fatal("valid observation not advertised")
	}
	g.RuntimeProfiles = nil
	copyRuntimeProfiles(caps, g)
	if _, ok := caps["runtime_profiles"]; ok {
		t.Fatal("missing capability retained")
	}
	caps["runtime_profiles"] = []string{"old"}
	caps["runtime_profiles_generation_sha256"] = "old"
	copyRuntimeProfiles(caps, hostruntime.GenerationObservation{})
	if len(caps) != 0 {
		t.Fatal("failed observation retained stale capability", caps)
	}
}
