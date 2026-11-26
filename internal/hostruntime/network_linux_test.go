//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestUncertainNetworkCreationRetainsProtection(t *testing.T) {
	for _, kind := range []string{"link", "table"} {
		t.Run(kind, func(t *testing.T) {
			n := &smokeNetwork{outer: "aco123", inner: "aci123", table: "acsm_123", tableOwned: true, linkUncertain: kind == "link", tableUncertain: kind == "table"}
			n.executor = func(_ context.Context, _, binary string, args ...string) ([]byte, error) {
				if strings.Contains(strings.Join(args, " "), "delete") || strings.Contains(strings.Join(args, " "), " del ") {
					t.Fatal("deleted uncertain resource")
				}
				if kind == "link" {
					return []byte(`[{"ifname":"aco123"}]`), nil
				}
				return []byte(`{"nftables":[{"table":{"name":"acsm_123"}}]}`), nil
			}
			if n.cleanup(context.Background()) == nil {
				t.Fatal("claimed cleanup despite ambiguous creation")
			}
		})
	}
}
func TestFailedNetworkCreationRequiresObservedAbsence(t *testing.T) {
	n := &smokeNetwork{linkUncertain: true, tableUncertain: true}
	n.executor = func(_ context.Context, _, binary string, args ...string) ([]byte, error) {
		if binary == "/usr/sbin/ip" {
			return []byte(`[]`), nil
		}
		return []byte(`{"nftables":[]}`), nil
	}
	if e := n.cleanup(context.Background()); e != nil {
		t.Fatal(e)
	}
	n.linkUncertain = true
	n.executor = func(context.Context, string, string, ...string) ([]byte, error) {
		return nil, errors.New("observation unavailable")
	}
	if n.cleanup(context.Background()) == nil {
		t.Fatal("ignored failed absence observation")
	}
}

// SEC-06: with the ARP guard, a forged source cannot resolve the gateway, so
// both smoke spoof probes pin the gateway neighbour after their last link or
// address change, as the pool probe does.
func TestSmokeSpoofProbesPinGatewayNeighbor(t *testing.T) {
	mac := "02:11:22:33:44:55"
	pin := "/bin/busybox arp -i eth0 -s 10.250.0.1 " + mac
	ip := smokeSpoofIPConfiguration(mac)
	if !strings.HasSuffix(ip, pin) || strings.LastIndex(ip, pin) < strings.LastIndex(ip, "ip addr add 10.250.0.6/24") {
		t.Fatal("spoof-ip probe depends on ARP from the forged address", ip)
	}
	spoof := smokeSpoofMACConfiguration(mac)
	route := "/bin/busybox ip route replace default via 10.250.0.1"
	if !strings.HasSuffix(spoof, pin) || strings.LastIndex(spoof, route) < strings.LastIndex(spoof, "ip link set eth0 up") || strings.LastIndex(spoof, route) > strings.LastIndex(spoof, pin) {
		t.Fatal("spoof-mac probe depends on ARP after the link reset", spoof)
	}
	if !strings.Contains(spoof, "ip link set eth0 address 06:00:0a:fa:00:03") || !strings.Contains(spoof, "ip addr add 10.250.0.2/30") {
		t.Fatal("spoof-mac probe no longer forges the MAC on the assigned address", spoof)
	}
}
