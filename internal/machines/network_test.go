package machines

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLegacyNetworkModeSerialization(t *testing.T) {
	spec := TemplateSpec{Name: "legacy"}
	raw, e := json.Marshal(spec)
	if e != nil || strings.Contains(string(raw), "network_mode") || spec.EffectiveNetworkMode() != "isolated_no_nic" {
		t.Fatal(string(raw), e)
	}
	for _, mode := range []string{"isolated_no_nic", "unrestricted_ipv4", "restricted_ipv6"} {
		if validNetworkMode(mode) {
			t.Fatal("noncanonical mode accepted", mode)
		}
	}
	spec.NetworkMode = "restricted_ipv4_egress"
	if !validNetworkMode(spec.NetworkMode) || spec.EffectiveNetworkMode() != spec.NetworkMode {
		t.Fatal(spec)
	}
}
