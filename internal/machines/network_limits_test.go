package machines

import (
	"encoding/json"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"strings"
	"testing"
)

// Templates expose the effective per-guest network limits for describe and the
// dashboard. The value is derived, never part of the hashed TemplateSpec.
func TestTemplateEffectiveNetworkLimits(t *testing.T) {
	s := TemplateSpec{Name: "lab", Pool: "lab", ArtifactPolicyID: "policy", VCPUs: 1, MemoryMiB: 256, OverheadMiB: 512, DiskMiB: 256, SnapshotMiB: 512}
	if s.EffectiveNetworkLimits() != nil {
		t.Fatal("no-NIC template reports network limits")
	}
	s.NetworkMode = "restricted_ipv4_egress"
	if got := s.EffectiveNetworkLimits(); got == nil || *got != runtimeprofile.DefaultNetworkLimits() {
		t.Fatalf("legacy restricted template must report defaults: %+v", got)
	}
	shape := runtimeprofile.Legacy()
	shape.Network = runtimeprofile.NetworkLimits{EgressKbps: 2_000, MaxConnections: 64}
	s.RuntimeProfile, s.RuntimeProfileSHA256 = &shape, shape.SHA256()
	if !s.ValidRuntimeProfile() || !s.QualifiedRuntimeProfile() {
		t.Fatal("explicit network limits refused")
	}
	got := s.EffectiveNetworkLimits()
	if got == nil || got.EgressKbps != 2_000 || got.MaxConnections != 64 || got.IngressKbps != runtimeprofile.DefaultIngressKbps {
		t.Fatalf("effective limits: %+v", got)
	}
	raw, _ := json.Marshal(s)
	if strings.Contains(string(raw), "effective_network_limits") {
		t.Fatal("derived limits leaked into the hashed spec")
	}
	tpl := Template{ID: "t", Spec: s, EffectiveNetworkLimits: got}
	raw, _ = json.Marshal(tpl)
	if !strings.Contains(string(raw), `"effective_network_limits":{"egress_kbps":2000,"ingress_kbps":100000,"egress_packets_per_second":20000,"new_connections_per_second":100,"max_connections":64}`) {
		t.Fatalf("describe JSON: %s", raw)
	}
	bad := shape
	bad.Network.MaxConnections = 1
	s.RuntimeProfile, s.RuntimeProfileSHA256 = &bad, bad.SHA256()
	if s.ValidRuntimeProfile() || s.EffectiveNetworkLimits() != nil {
		t.Fatal("out-of-bounds limits accepted")
	}
}
