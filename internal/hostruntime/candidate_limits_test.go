package hostruntime

import (
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"strings"
	"testing"
)

func TestCandidateLimits(t *testing.T) {
	challenge := strings.Repeat("a", 64)
	g := upgradeFactGeneration()
	if _, err := candidateLimits(g, challenge); err == nil {
		t.Fatal("accepted running envelope")
	}
	g.ResourceEnvelope = nil
	for _, bad := range []string{"", strings.Repeat("0", 64), strings.ToUpper(challenge), challenge + "a"} {
		if _, err := candidateLimits(g, bad); err == nil {
			t.Fatal("invalid challenge")
		}
	}
	for _, explicit := range []bool{false, true} {
		shape := runtimeprofile.Legacy()
		memory, cpu, pids := "805306368", "100000 100000", "64"
		if explicit {
			shape.MemoryMiB, shape.VCPUs, shape.PidsMax = 512, 3, 200
			g.RuntimeProfile, g.RuntimeProfileSHA256 = &shape, shape.SHA256()
			memory, cpu, pids = "1073741824", "300000 100000", "200"
		}
		c, err := candidateLimits(g, challenge)
		if err != nil || !c.Answers(challenge) || !c.Stack.Valid() || c.Stack.SHA256 != stoppedStackDigest(g) || c.ProfileSHA256 != shape.SHA256() || c.MemoryMax != memory || c.CPUMax != cpu || c.PidsMax != pids {
			t.Fatal(c, err)
		}
	}
	g.RuntimeProfileSHA256 = ""
	if _, err := candidateLimits(g, challenge); err == nil {
		t.Fatal("unbound shape")
	}
	if c, err := ObserveCandidateLimitsWithPolicy(t.Context(), Profile{}, nil, challenge); err == nil || c != (CandidateLimits{}) {
		t.Fatal("missing policy")
	}
}
