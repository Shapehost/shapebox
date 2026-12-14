package networkprofile

import (
	"fmt"
	"testing"
)

func slotConfig(slot int) NetworkConfig {
	return NetworkConfig{
		Slot:       slot,
		GuestCIDR:  fmt.Sprintf("10.252.0.%d/30", 4*slot+2),
		Gateway:    fmt.Sprintf("10.252.0.%d", 4*slot+1),
		MAC:        fmt.Sprintf("06:00:fc:00:%02x:02", slot),
		GatewayMAC: "02:00:00:00:ab:01",
	}
}

func TestNetworkConfigBindsOnePoolSlot(t *testing.T) {
	for slot := 0; slot <= 33; slot++ {
		c := slotConfig(slot)
		if c.Valid() != (slot >= 1 && slot <= 32) {
			t.Fatalf("unexpected admission for %+v", c)
		}
		if !c.Valid() {
			continue
		}
		for other := 1; other <= 32; other++ {
			if other == slot {
				continue
			}
			foreign := slotConfig(other)
			for _, change := range []func(*NetworkConfig){
				func(q *NetworkConfig) { q.Slot = other },
				func(q *NetworkConfig) { q.GuestCIDR = foreign.GuestCIDR },
				func(q *NetworkConfig) { q.Gateway = foreign.Gateway },
				func(q *NetworkConfig) { q.MAC = foreign.MAC },
			} {
				q := c
				change(&q)
				if q.Valid() {
					t.Fatalf("mixed slots %d and %d accepted: %+v", slot, other, q)
				}
			}
		}
	}
}

func TestNetworkConfigRequiresCanonicalGateway(t *testing.T) {
	c := slotConfig(32)
	for _, mac := range []string{
		"", c.MAC, "00:00:00:00:00:00", "01:00:00:00:00:01", "ff:ff:ff:ff:ff:ff",
		"02-00-00-00-ab-01", "02:00:00:00:AB:01", "02:00:00:00:00:00:ab:01",
	} {
		c.GatewayMAC = mac
		if c.Valid() {
			t.Fatalf("accepted gateway MAC %q", mac)
		}
	}
}
