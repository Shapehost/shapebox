package runtimeprofile

import (
	"encoding/json"
	"testing"
)

// Shapes without network limits must keep their historical JSON and SHA256,
// which templates, qualification receipts and checkpoint manifests pin.
func TestNetworkLimitsPreserveLegacyIdentity(t *testing.T) {
	raw, e := json.Marshal(Legacy())
	if e != nil || string(raw) != `{"version":1,"vcpus":1,"memory_mib":256,"overhead_mib":512,"disk_mib":256,"snapshot_mib":512,"pids_max":64}` {
		t.Fatalf("legacy JSON changed: %s", raw)
	}
	var decoded Shape
	if json.Unmarshal(raw, &decoded) != nil || decoded != Legacy() || decoded.Network != (NetworkLimits{}) {
		t.Fatal("legacy decode")
	}
	if Legacy().EffectiveNetworkLimits() != DefaultNetworkLimits() {
		t.Fatal("legacy shape must receive defaults")
	}
	limited := Legacy()
	limited.Network.EgressKbps = 2_000
	raw, _ = json.Marshal(limited)
	if string(raw) != `{"version":1,"vcpus":1,"memory_mib":256,"overhead_mib":512,"disk_mib":256,"snapshot_mib":512,"pids_max":64,"network":{"egress_kbps":2000}}` {
		t.Fatalf("explicit limit JSON: %s", raw)
	}
	if !limited.Valid() || limited.SHA256() == Legacy().SHA256() {
		t.Fatal("explicit network limits are part of the shape identity")
	}
	eff := limited.EffectiveNetworkLimits()
	if eff.EgressKbps != 2_000 || eff.IngressKbps != DefaultIngressKbps || !eff.Complete() {
		t.Fatalf("partial limits must default the rest: %+v", eff)
	}
}

func TestNetworkLimitsBounds(t *testing.T) {
	d := DefaultNetworkLimits()
	if !d.Complete() || (NetworkLimits{}).Complete() || !(NetworkLimits{}).Valid() {
		t.Fatal("defaults")
	}
	if d.EgressBytesPerSecond() != 6_250_000 || d.IngressBytesPerSecond() != 12_500_000 || d.PacketBurst() != 5_000 || d.NewConnectionBurst() != 200 {
		t.Fatalf("derived values: %+v", d)
	}
	// Every bandwidth floor keeps one second of bucket above a 64 KiB segment.
	if (NetworkLimits{EgressKbps: MinBandwidthKbps}).EgressBytesPerSecond() <= 65_536 {
		t.Fatal("bandwidth floor below a GSO segment")
	}
	bad := []NetworkLimits{
		{EgressKbps: MinBandwidthKbps - 1}, {EgressKbps: MaxBandwidthKbps + 1}, {EgressKbps: -1},
		{IngressKbps: MinBandwidthKbps - 1}, {IngressKbps: MaxBandwidthKbps + 1},
		{EgressPacketsPerSecond: MinPacketsPerSecond - 1}, {EgressPacketsPerSecond: MaxPacketsPerSecond + 1},
		{NewConnectionsPerSecond: -1}, {NewConnectionsPerSecond: MaxNewConnections + 1},
		{MaxConnections: MinMaxConnections - 1}, {MaxConnections: MaxMaxConnections + 1},
	}
	for _, l := range bad {
		s := Legacy()
		s.Network = l
		if l.Valid() || s.Valid() || s.SHA256() != "" || l.Effective() != (NetworkLimits{}) || l.Effective().Complete() {
			t.Fatalf("out-of-bounds limits accepted: %+v", l)
		}
	}
	edge := NetworkLimits{EgressKbps: MaxBandwidthKbps, IngressKbps: MinBandwidthKbps, EgressPacketsPerSecond: MaxPacketsPerSecond, NewConnectionsPerSecond: MinNewConnections, MaxConnections: MaxMaxConnections}
	if !edge.Complete() || edge.Effective() != edge {
		t.Fatal("bounds must be inclusive")
	}
	var strict Shape
	if json.Unmarshal([]byte(`{"version":1,"vcpus":1,"memory_mib":256,"overhead_mib":512,"disk_mib":256,"snapshot_mib":512,"pids_max":64,"network":{"max_connections":8}}`), &strict) != nil || strict.Valid() {
		t.Fatal("decoded out-of-bounds limits accepted")
	}
}
