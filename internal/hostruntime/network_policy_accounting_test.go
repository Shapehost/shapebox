package hostruntime

import (
	"maps"
	"net/netip"
	"testing"
)

// The qualification probes use named counters to distinguish the reason for
// refusal. A drop in a different rule can give the same verdict but invalidate
// the evidence. Evaluate one packet at a time, including competing refusals.
func TestPoolPolicyDropAccounting(t *testing.T) {
	for _, limits := range []struct {
		guests                                       []guestTopology
		bytes, packets, newRate, concurrent, inbound int64
	}{
		{limitTopologies(t, testGuestLimits), 6_250_000, 20_000, 100, 1024, 12_500_000},
		{limitTopologies(t, tightGuestLimits), 1_000_000, 2_000, 20, 32, 2_000_000},
	} {
		for _, g := range limits.guests[1:] {
			check := func(label string, p nftPacket, counters ...string) {
				t.Helper()
				g.namespace.counts = map[string]uint64{}
				want := map[string]uint64{}
				for _, name := range counters {
					want[name]++
				}
				allowed := admit(t, []nftTable{g.namespace}, p)
				if allowed != (len(want) == 0) || !maps.Equal(g.namespace.counts, want) {
					t.Fatalf("slot %d %s: allowed=%v counters=%v, want %v", g.slot, label, allowed, g.namespace.counts, want)
				}
			}
			dns := nftPacket{family: 4, iif: "tap0", oif: g.inner, mac: g.a.MAC,
				src: netip.MustParseAddr(g.a.GuestIP), dst: netip.MustParseAddr(g.a.DNSServer),
				proto: "udp", dport: 53, state: "new"}
			check("DNS", dns)
			p := dns
			p.dst = netip.MustParseAddr("8.8.8.8")
			check("alternate DNS", p, "other_drops")
			p.dst = netip.MustParseAddr("169.254.169.254")
			p.proto, p.dport = "tcp", 80
			check("metadata", p, "private_drops")
			p.dst, p.oif = netip.MustParseAddr(g.a.Gateway), ""
			check("gateway", p, "host_drops")

			// SEC-75: unreplied UDP remains new. Simulate the supplied
			// conntrack state here, without assuming kernel deduplication.
			p = dns
			p.newRate, p.concurrent = limits.newRate, limits.concurrent
			check("new at both caps", p)
			p.concurrent++
			check("over concurrent cap", p, "conn_limit_drops")
			p.newRate++
			check("over both caps", p, "conn_rate_drops")
			p.state = "established"
			check("answered DNS", p)
			p.packetRate = limits.packets + 1
			check("packet flood", p, "egress_packet_drops")
			p.byteRate = limits.bytes + 1
			check("byte and packet flood", p, "egress_rate_drops")
			p.src = netip.MustParseAddr(persistentSpoofIP(g.slot))
			check("spoofed flood", p, "ip_spoof_drops")
			p.mac = "06:ff:ff:ff:ff:ff"
			check("IPv4 MAC spoof", p, "mac_spoof_drops", "mac_spoof_ipv4_drops")
			p.family = 6
			p.src, p.dst = netip.MustParseAddr("fd00::2"), netip.MustParseAddr("2606:4700:4700::1111")
			check("IPv6 MAC spoof", p, "mac_spoof_drops")
			p.mac = g.a.MAC
			check("IPv6 flood", p, "ipv6_drops")

			p = dns
			p.src, p.dst = dns.dst, dns.src
			p.iif, p.oif = dns.oif, dns.iif
			p.dport, p.byteRate = 45000, limits.inbound
			check("unsolicited inbound", p, "other_drops")
			p.state = "established"
			check("reply at cap", p)
			p.byteRate++
			check("reply over cap", p, "ingress_rate_drops")
		}
	}
}
