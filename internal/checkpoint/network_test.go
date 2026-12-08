package checkpoint

import (
	"bytes"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/networkprofile"
	"strings"
	"testing"
)

func networkFixture() *NetworkSnapshot {
	return &NetworkSnapshot{AgentEpoch: strings.Repeat("f", 32), Config: networkprofile.NetworkConfig{Slot: 1, GuestCIDR: "10.252.0.6/30", Gateway: "10.252.0.5", MAC: "06:00:fc:00:01:02", GatewayMAC: "02:00:00:00:00:01"}, IfIndex: 2}
}
func TestManifestNetworkSnapshotBindingAndLegacyEncoding(t *testing.T) {
	m := fixtureManifest()
	legacy, _ := json.Marshal(m)
	if bytes.Contains(legacy, []byte(`"network"`)) {
		t.Fatal("legacy encoding changed")
	}
	pin := m.SHA256()
	m.Network = networkFixture()
	if m.Valid() {
		t.Fatal("NIC data on noNIC accepted")
	}
	m.Network = nil
	if m.SHA256() != pin {
		t.Fatal("legacy hash changed")
	}
	m.Source.NetworkMode = "restricted_ipv4_egress"
	if m.Valid() {
		t.Fatal("missing network state accepted")
	}
	m.Network = networkFixture()
	if !m.Valid() {
		t.Fatal("network fixture invalid")
	}
	raw, _ := json.Marshal(m)
	round, e := DecodeManifest(raw)
	if e != nil || !m.Equal(round) || !m.Network.Equal(round.Network) {
		t.Fatal("network roundtrip failed")
	}
	original := m.SHA256()
	for _, mutate := range []func(*NetworkSnapshot){func(n *NetworkSnapshot) { n.AgentEpoch = strings.Repeat("e", 32) }, func(n *NetworkSnapshot) { n.RebindSequence = 1 }, func(n *NetworkSnapshot) { n.IfIndex = 3 }, func(n *NetworkSnapshot) { n.Config.GatewayMAC = "02:00:00:00:00:02" }} {
		copy := *m.Network
		mutate(&copy)
		changed := m
		changed.Network = &copy
		if !changed.Valid() || changed.SHA256() == original || changed.Equal(m) {
			t.Fatal("network evidence not hash bound")
		}
	}
	for _, mutate := range []func(*NetworkSnapshot){func(n *NetworkSnapshot) { n.AgentEpoch = "bad" }, func(n *NetworkSnapshot) { n.RebindSequence = 1024 }, func(n *NetworkSnapshot) { n.IfIndex = 0 }, func(n *NetworkSnapshot) { n.Config.Gateway = "10.252.0.9" }} {
		copy := *m.Network
		mutate(&copy)
		changed := m
		changed.Network = &copy
		if changed.Valid() {
			t.Fatal("invalid network evidence accepted")
		}
	}
}
