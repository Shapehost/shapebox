package localhelper

import (
	"context"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/resourcepolicy"
	"strings"
	"testing"
)

func TestResourceEnvelopeConfigFailsBeforeFilesystem(t *testing.T) {
	for _, c := range []Config{{ResourcePolicy: &resourcepolicy.Policy{}}, {ResourcePolicy: &resourcepolicy.Policy{Version: 1, Node: resourcepolicy.NodeProcess{MemoryMaxBytes: 1, TransferSlots: 1}, Host: resourcepolicy.HostAllocation{SystemReserveBytes: 1, HelperReserveBytes: 1, NodeReserveBytes: 1, RuntimeBudgetBytes: 1}}}} {
		if err := validateConfig(c); err == nil || !strings.Contains(err.Error(), "resource envelope") {
			t.Fatal("missing explicit fleet accepted", err)
		}
	}
	ctx := context.Background()
	if resourceContext(ctx, Config{}) != ctx {
		t.Fatal("legacy context modified")
	}
	raw, e := json.Marshal(Config{})
	if e != nil || strings.Contains(string(raw), "resource_policy") {
		t.Fatal("legacy config acquired policy", string(raw), e)
	}
}
