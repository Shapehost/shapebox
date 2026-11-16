package localhelper

import (
	"github.com/ccycv/agents-cloud/internal/hostruntime"
	"strings"
	"testing"
)

func TestResumeRetirementPolicyRequiresConfiguredFleet(t *testing.T) {
	p := hostruntime.CheckpointResumeRetirementPolicy{Version: 1, HistoricalHelperSHA256: strings.Repeat("a", 64), HistoricalProvenanceSHA256: strings.Repeat("b", 64), HistoricalHelperPath: "/opt/retained/node-agent", Contract: "prepare-ownership-before-start-v1"}
	if !p.Valid() {
		t.Fatal("policy fixture")
	}
	if err := validateConfig(Config{ResumeRetirementPolicy: &p}); err == nil || !strings.Contains(err.Error(), "initialized fleet") {
		t.Fatal("policy admitted without fleet", err)
	}
	p.Contract = "caller-asserted"
	if p.Valid() {
		t.Fatal("unknown launch contract accepted")
	}
}
