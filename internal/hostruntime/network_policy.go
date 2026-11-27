package hostruntime

import (
	"errors"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/runtimeprofile"
	"net/netip"
	"strings"
)

var deniedNetworks = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"}

func validateNetworkRoute(destination string) error {
	if destination == "" || destination == "default" {
		return nil
	}
	p, err := netip.ParsePrefix(destination)
	if err != nil {
		a, e := netip.ParseAddr(destination)
		if e != nil {
			return errors.New("unrecognized host route")
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if !p.Addr().Is4() || p.Bits() == 0 {
		return nil
	}
	for _, reserved := range []string{"10.250.0.0/30", "10.251.0.0/30"} {
		if p.Overlaps(netip.MustParsePrefix(reserved)) {
			return errors.New("reserved smoke subnet overlaps existing route")
		}
	}
	return nil
}

// guestNetworkLimits returns the complete limit set a namespace table enforces.
// Setup refuses incomplete limits before generating policy; this fallback only
// keeps the generator total and never yields an unlimited table.
func guestNetworkLimits(l runtimeprofile.NetworkLimits) runtimeprofile.NetworkLimits {
	if l = l.Effective(); !l.Complete() {
		return runtimeprofile.DefaultNetworkLimits()
	}
	return l
}

// guestLimitRules renders the per-guest resource limits for the VM-namespace
// table. Every rule matches on the TAP only and carries no address-family
// qualifier, so the same limiters bind IPv4 and any future guest IPv6 alike.
//
//   - prerouting priority -300 (after defragmentation at -400, before conntrack
//     at -200): every guest-originated byte and packet, whatever its
//     destination, is policed before it can create conntrack state;
//   - forward: new flows are rate limited and capped by a per-table conncount
//     list before the destination allowlist, and replies towards the guest are
//     policed before the established/related accept.
//
// The table exists once per VM network namespace, so every limiter's state is
// private to one guest; another tenant cannot spend or observe it.
func guestLimitRules(ingress string, l runtimeprofile.NetworkLimits) (guard, egress, inbound string) {
	l = guestNetworkLimits(l)
	guard = fmt.Sprintf(`
 iifname "%s" limit rate over %d bytes/second counter name egress_rate_drops drop
 iifname "%s" limit rate over %d/second burst %d packets counter name egress_packet_drops drop`, ingress, l.EgressBytesPerSecond(), ingress, l.EgressPacketsPerSecond, l.PacketBurst())
	egress = fmt.Sprintf(` iifname "%s" ct state new limit rate over %d/second burst %d packets counter name conn_rate_drops drop
 iifname "%s" ct state new ct count over %d counter name conn_limit_drops drop
`, ingress, l.NewConnectionsPerSecond, l.NewConnectionBurst(), ingress, l.MaxConnections)
	inbound = fmt.Sprintf(` oifname "%s" limit rate over %d bytes/second counter name ingress_rate_drops drop
`, ingress, l.IngressBytesPerSecond())
	return guard, egress, inbound
}

// networkPolicy renders one guest's table. The outer (host namespace) table
// carries no limiters: all guest traffic must first cross the VM namespace
// table, which holds the per-guest limits.
func networkPolicy(table, ingress, egress string, outer bool, limits runtimeprofile.NetworkLimits) string {
	policy := "drop"
	nat := ""
	spoof := "iifname \"tap0\" ether saddr != 06:00:0a:fa:00:02 counter name mac_spoof_drops drop\n"
	limitCounters := "\n counter egress_rate_drops { }\n counter egress_packet_drops { }\n counter conn_rate_drops { }\n counter conn_limit_drops { }\n counter ingress_rate_drops { }"
	limitGuard, limitEgress, limitInbound := guestLimitRules(ingress, limits)
	if outer {
		policy = "accept"
		spoof = ""
		nat = fmt.Sprintf(`chain nat { type nat hook postrouting priority srcnat; policy accept; ip saddr 10.250.0.2 oifname "%s" masquerade; }`, egress)
		limitCounters, limitGuard, limitEgress, limitInbound = "", "", "", ""
	}
	// SEC-06: the guard runs at prerouting -300, after conntrack's IPv4
	// defragmentation (-400, registered because these tables use ct
	// expressions), so the filter sees whole datagrams. A packet that still
	// carries MF or a fragment offset here was not reassembled and is dropped,
	// as is any IPv4 header with options (IHL != 5): no guest needs them, and
	// source routing or other option processing must not be reachable.
	// Their counters are anonymous on purpose: the allow-retry record pins
	// the named counter set of both tables (AllowProbeRetryCounterKeys), and
	// helpers and readers of earlier releases require exactly that set.
	guard := fmt.Sprintf(`chain ingress_guard { type filter hook prerouting priority -300; policy accept;
 %s
 iifname "%s" meta nfproto ipv6 counter name ipv6_drops drop
 iifname "%s" ip saddr != 10.250.0.2 counter name ip_spoof_drops drop
 iifname "%s" ip frag-off & 0x3fff != 0 counter drop
 iifname "%s" ip hdrlength != 5 counter drop%s
 }`, spoof, ingress, ingress, ingress, ingress, limitGuard)
	spoof = ""
	return fmt.Sprintf(`table inet %s {
 counter private_drops { }
 counter host_drops { }
 counter other_drops { }
 counter ip_spoof_drops { }
 counter mac_spoof_drops { }
 counter ipv6_drops { }%s
 set denied4 { type ipv4_addr; flags interval; elements = { %s } }
 %s
 chain input_guard { type filter hook input priority -20; policy %s;
 iifname "%s" counter name host_drops drop
 }
 chain guest_egress {
 ip daddr @denied4 counter name private_drops drop
 ip daddr 1.1.1.1 udp dport 53 accept
 ip daddr 1.1.1.1 tcp dport 53 accept
 meta nfproto ipv4 tcp dport { 80, 443 } accept
 counter name other_drops drop
 }
 chain forward_guard { type filter hook forward priority -20; policy %s;
 %s%s iifname "%s" oifname "%s" ip saddr 10.250.0.2 jump guest_egress
 iifname "%s" counter name other_drops drop
%s oifname "%s" ip daddr 10.250.0.2 ct state established,related accept
 oifname "%s" counter name other_drops drop
 }
 %s
}
`, table, limitCounters, strings.Join(deniedNetworks, ", "), guard, policy, ingress, policy, spoof, limitEgress, ingress, egress, ingress, limitInbound, ingress, ingress, nat)
}

// guestARPPolicy renders the VM-namespace ARP guard (SEC-06). The inet family
// never sees ARP, so the guard is a separate arp-family table with the same
// name as the namespace's inet table, installed in the same nft transaction
// (guestNamespacePolicy) and bound by the same namespace policy digest.
//
// Only an Ethernet/IPv4 request or reply sent from the guest's own MAC, whose
// sender is the guest's own assigned IPv4 address and MAC, is processed. Everything else from the TAP is
// dropped before the VM namespace's ARP code runs: a hostile guest cannot
// claim the gateway, another tenant or any other address, cannot announce a
// different MAC for its own address, and cannot make the namespace create
// neighbour entries for arbitrary sender addresses (the neighbour table's
// garbage-collection thresholds are shared by every namespace on the host).
// Gratuitous ARP for the guest's own address and MAC is still accepted.
func guestARPPolicy(table, ingress, guestIP, mac string) string {
	return fmt.Sprintf(`table arp %[1]s {
 counter arp_spoof_drops { }
 counter arp_malformed_drops { }
 chain arp_guard { type filter hook input priority 0; policy accept;
 iifname "%[2]s" ether saddr != %[4]s counter name arp_spoof_drops drop
 iifname "%[2]s" arp htype != 1 counter name arp_malformed_drops drop
 iifname "%[2]s" arp ptype != ip counter name arp_malformed_drops drop
 iifname "%[2]s" arp hlen != 6 counter name arp_malformed_drops drop
 iifname "%[2]s" arp plen != 4 counter name arp_malformed_drops drop
 iifname "%[2]s" arp operation != { request, reply } counter name arp_malformed_drops drop
 iifname "%[2]s" arp saddr ether != %[4]s counter name arp_spoof_drops drop
 iifname "%[2]s" arp saddr ip != %[3]s counter name arp_spoof_drops drop
 }
}
`, table, ingress, guestIP, mac)
}

// smokeNamespacePolicy is the complete VM-namespace ruleset of the smoke
// network (smokeNetwork.setup): its inet table and the ARP guard bound to the
// smoke guest's fixed address and MAC (runner_linux.go configures the same MAC
// on the guest).
func smokeNamespacePolicy(table, egress string, limits runtimeprofile.NetworkLimits) string {
	return guestNamespacePolicy(networkPolicy(table, "tap0", egress, false, limits), table, "tap0", "10.250.0.2", "06:00:0a:fa:00:02")
}

// guestNamespacePolicy is the complete VM-namespace ruleset: the inet table
// and its ARP guard, loaded by one nft -f transaction so neither exists alone.
func guestNamespacePolicy(inet, table, ingress, guestIP, mac string) string {
	return inet + guestARPPolicy(table, ingress, guestIP, mac)
}
