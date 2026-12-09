package serviceinstall

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"strings"
	"testing"
)

func TestResourceEnvelopeInstallerExplicitOptIn(t *testing.T) {
	p := publicationPlanFixture(t)
	p.Config.ResourcePolicy = &resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 256 << 20, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1 << 30, HelperReserveBytes: 256 << 20, NodeReserveBytes: 256 << 20, RuntimeBudgetBytes: 3 << 30}}
	p.Snapshot.MemoryTotalBytes = 8 << 30
	before, _ := json.Marshal(generatedHelperConfig(p))
	if strings.Contains(string(before), "resource_policy") {
		t.Fatal("legacy resource policy silently opted in")
	}
	node, helper := renderUnits(p)
	p.NodeUnit, p.HelperUnit = node, helper
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	raw, _ := json.Marshal(p)
	if strings.Contains(string(raw), "resource_envelope") {
		t.Fatal("false optin changed old plan bytes")
	}
	var replay Plan
	if e := decode(raw, &replay); e != nil {
		t.Fatal(e)
	}
	if e := ValidatePlan(replay); e != nil {
		t.Fatal(e)
	}
	again, _ := json.Marshal(generatedHelperConfig(replay))
	if string(again) != string(before) {
		t.Fatal("old helper config changed after plan replay")
	}
	p.Config.ResourceEnvelope = true
	after, _ := json.Marshal(generatedHelperConfig(p))
	if !strings.Contains(string(after), "resource_policy") {
		t.Fatal("optin omitted helper policy")
	}
	n, h := renderUnits(p)
	if n != node || h != helper {
		t.Fatal("envelope observation changed existing limits")
	}
	p.ProposedActions = actions(p)
	p.Digest = planHash(p)
	if e := ValidatePlan(p); e != nil {
		t.Fatal(e)
	}
	p.Config.ResourcePolicy = nil
	p.Digest = planHash(p)
	if ValidatePlan(p) == nil {
		t.Fatal("envelope without policy accepted")
	}
}
