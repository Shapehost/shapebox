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

// SEC-06: smoke setup loads the namespace inet table and its ARP guard in its
// first command, one nft transaction in the VM namespace, bound to the smoke
// guest's address and MAC. Nothing else runs after that command fails.
func TestSmokeSetupInstallsARPGuardInOneTransaction(t *testing.T) {
	requireForwarding(t)
	requirePoolTransactionLock(t)
	n := newSmokeNetwork("0123456789abcdef", "ac-smoke-test")
	var loads []string
	after := 0
	n.executor = func(_ context.Context, input, binary string, args ...string) ([]byte, error) {
		command := binary + " " + strings.Join(args, " ")
		switch {
		case len(loads) > 0:
			after++
			return nil, errors.New("unexpected command after the failed namespace load")
		case strings.HasSuffix(command, "/usr/sbin/nft -f -"):
			loads = append(loads, input)
			if !strings.Contains(command, "netns exec ac-smoke-test /usr/sbin/nft") {
				t.Fatal("namespace policy loaded outside the VM namespace:", command)
			}
			return nil, errors.New("stop after the namespace load")
		case strings.Contains(command, "route show default"):
			return []byte(`[{"dev":"eth0"}]`), nil
		case binary == "/usr/sbin/nft":
			return []byte(`{"nftables":[]}`), nil
		default:
			return []byte(`[]`), nil
		}
	}
	if e := n.setup(context.Background(), 61001); e == nil {
		t.Fatal("setup ignored the failed namespace load")
	}
	n.cleanup(context.Background())
	if len(loads) != 1 || after != 0 {
		t.Fatalf("namespace policy loads %d, commands after the failed load %d", len(loads), after)
	}
	if loads[0] != smokeNamespacePolicy(n.table, n.inner, n.limits) || !strings.Contains(loads[0], "table inet "+n.table+" {") || !strings.Contains(loads[0], "table arp "+n.table+" {") {
		t.Fatalf("smoke namespace transaction is not the inet table plus its ARP guard:\n%s", loads[0])
	}
	for _, bound := range []string{`"tap0" ether saddr != 06:00:0a:fa:00:02 counter name arp_spoof_drops`, "arp saddr ether != 06:00:0a:fa:00:02 ", "arp saddr ip != 10.250.0.2 "} {
		if !strings.Contains(loads[0], bound) {
			t.Fatal("smoke ARP guard not bound to the smoke guest:", bound)
		}
	}
}
