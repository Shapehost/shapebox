package guestprotocol

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func rebindConfig(slot int) NetworkConfig {
	if slot == 1 {
		return NetworkConfig{Slot: 1, GuestCIDR: "10.252.0.6/30", Gateway: "10.252.0.5", MAC: "06:00:fc:00:01:02", GatewayMAC: "02:00:00:00:01:01"}
	}
	return NetworkConfig{Slot: 2, GuestCIDR: "10.252.0.10/30", Gateway: "10.252.0.9", MAC: "06:00:fc:00:02:02", GatewayMAC: "02:00:00:00:02:01"}
}
func rebindFixture() NetworkRebindRequest {
	return NetworkRebindRequest{Version: 1, ResumeOperationID: strings.Repeat("a", 32), ResumeCommandSHA256: strings.Repeat("b", 64), RuntimeID: strings.Repeat("c", 32), GuestBootID: "01234567-89ab-cdef-0123-456789abcdef", AgentEpoch: strings.Repeat("d", 32), Generation: 1, ClaimSHA256: strings.Repeat("e", 64), SourceConfig: rebindConfig(1), TargetConfig: rebindConfig(2)}
}

type modelNetwork struct {
	observation NetworkObservation
	applyCalls  int
	fail        bool
	badReadback bool
}

func (m *modelNetwork) Observe(context.Context) (NetworkObservation, error) {
	return m.observation, nil
}
func (m *modelNetwork) Apply(_ context.Context, index int, c NetworkConfig) error {
	m.applyCalls++
	if index != m.observation.IfIndex {
		return errors.New("replaced")
	}
	m.observation.Up = false
	if m.fail {
		return errors.New("partial")
	}
	m.observation.Config = c
	m.observation.Up = true
	if m.badReadback {
		m.observation.DNS = "127.0.0.1"
	}
	return nil
}
func rebindModel(q NetworkRebindRequest) (*networkCoordinator, *modelNetwork) {
	m := &modelNetwork{observation: NetworkObservation{IfIndex: 3, Config: q.SourceConfig, Up: true, IPv6Disabled: true, DNS: "1.1.1.1"}}
	return newNetworkCoordinator(q.GuestBootID, q.AgentEpoch, m), m
}
func TestNetworkRebindExactReplayAndGeneration(t *testing.T) {
	q := rebindFixture()
	n, m := rebindModel(q)
	r, e := n.rebind(context.Background(), q)
	if e != "" || r.ValidateFor(q) != nil {
		t.Fatalf("rebind %s %+v", e, r)
	}
	replay, e := n.rebind(context.Background(), q)
	if e != "" || *replay != *r || m.applyCalls != 1 {
		t.Fatal("completed replay mutated network")
	}
	m.observation.Config.GatewayMAC = "02:00:00:00:ff:01"
	if _, e = n.rebind(context.Background(), q); e == "" {
		t.Fatal("cached reply concealed drift")
	}
	m.observation.Config = q.TargetConfig
	q2 := q
	q2.Generation = 2
	q2.ResumeOperationID = strings.Repeat("f", 32)
	q2.SourceConfig = q.TargetConfig
	q2.TargetConfig = q.SourceConfig
	if _, e = n.rebind(context.Background(), q2); e != "" {
		t.Fatal(e)
	}
	if _, e = n.rebind(context.Background(), q); e == "" {
		t.Fatal("old generation replay")
	}
}
func TestNetworkRebindPartialPinsRequestAndNeverAcknowledges(t *testing.T) {
	q := rebindFixture()
	n, m := rebindModel(q)
	m.fail = true
	if r, e := n.rebind(context.Background(), q); e == "" || r != nil {
		t.Fatal("partial acknowledged")
	}
	other := q
	other.ClaimSHA256 = strings.Repeat("f", 64)
	if _, e := n.rebind(context.Background(), other); e != "network_rebind_conflict" || m.applyCalls != 1 {
		t.Fatal("foreign pending admitted")
	}
	m.fail = false
	if r, e := n.rebind(context.Background(), q); e != "" || r.ValidateFor(q) != nil {
		t.Fatalf("same pending cannot finish: %s", e)
	}
}
func TestNetworkRebindRejectsBeforeMutation(t *testing.T) {
	for _, name := range []string{"boot", "epoch", "generation", "source", "index", "dns", "ipv6", "down"} {
		t.Run(name, func(t *testing.T) {
			q := rebindFixture()
			n, m := rebindModel(q)
			switch name {
			case "boot":
				q.GuestBootID = "11234567-89ab-cdef-0123-456789abcdef"
			case "epoch":
				q.AgentEpoch = strings.Repeat("f", 32)
			case "generation":
				q.Generation = 2
			case "source":
				m.observation.Config = q.TargetConfig
			case "index":
				m.observation.IfIndex = 0
			case "dns":
				m.observation.DNS = "127.0.0.1"
			case "ipv6":
				m.observation.IPv6Disabled = false
			case "down":
				m.observation.Up = false
			}
			if r, e := n.rebind(context.Background(), q); e == "" || r != nil || m.applyCalls != 0 {
				t.Fatal("invalid source mutated")
			}
		})
	}
	q := rebindFixture()
	n, m := rebindModel(q)
	m.badReadback = true
	if r, e := n.rebind(context.Background(), q); e == "" || r != nil || n.pending == nil {
		t.Fatal("bad readback completed")
	}
}
func TestNetworkRebindCanonicalBoundedContract(t *testing.T) {
	q := rebindFixture()
	if !q.Valid() {
		t.Fatal("fixture")
	}
	for _, change := range []func(*NetworkRebindRequest){func(q *NetworkRebindRequest) { q.Generation = 1025 }, func(q *NetworkRebindRequest) { q.TargetConfig.Slot = 33 }, func(q *NetworkRebindRequest) { q.TargetConfig.GuestCIDR = "10.252.0.10/24" }, func(q *NetworkRebindRequest) { q.TargetConfig.MAC = "06:00:fc:00:01:02" }, func(q *NetworkRebindRequest) { q.TargetConfig.GatewayMAC = "ff:ff:ff:ff:ff:ff" }, func(q *NetworkRebindRequest) { q.TargetConfig.GatewayMAC = "00:00:00:00:00:00" }, func(q *NetworkRebindRequest) { q.RuntimeID = "$(id)" }} {
		bad := q
		change(&bad)
		if bad.Valid() {
			t.Fatalf("accepted %+v", bad)
		}
	}
	n, _ := rebindModel(q)
	r, e := n.rebind(context.Background(), q)
	if e != "" {
		t.Fatal(e)
	}
	changed := q
	changed.ClaimSHA256 = strings.Repeat("f", 64)
	if r.ValidateFor(changed) == nil {
		t.Fatal("receipt not request bound")
	}
}
