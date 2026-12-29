package hostruntime

import (
	"fmt"
	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Per-guest network resource limits at the rule-generation level.
//
// The generated tables are evaluated by the fail-closed interpreter in
// network_policy_adversarial_test.go, which models a limiter in steady state:
// "limit rate over N" refuses a packet when the guest's offered rate in that
// packet's direction exceeds N, and "ct count over N" when the guest's tracked
// flows including the new one exceed N. Token-bucket timing, burst and the
// kernel's conncount garbage collection are proven by the opt-in Linux kernel
// test (TestPoolPolicyKernelGuestLimits), not here.

var testGuestLimits = runtimeprofile.DefaultNetworkLimits()

// tightGuestLimits differs from the defaults in every field, so a generator that
// ignored the profile would fail these tests.
var tightGuestLimits = runtimeprofile.NetworkLimits{EgressKbps: 8_000, IngressKbps: 16_000, EgressPacketsPerSecond: 2_000, NewConnectionsPerSecond: 20, MaxConnections: 32}

var limitCounters = []string{"egress_rate_drops", "egress_packet_drops", "conn_rate_drops", "conn_limit_drops", "ingress_rate_drops"}

func limitTopologies(t *testing.T, l runtimeprofile.NetworkLimits) []guestTopology {
	t.Helper()
	out := []guestTopology{smokeTopologyLimits(t, l)}
	for slot := 1; slot <= persistentNetworkSlots; slot++ {
		out = append(out, poolTopologyLimits(t, slot, l))
	}
	return out
}

func limitText(slot int, l runtimeprofile.NetworkLimits, outer bool) string {
	if slot == 0 {
		if outer {
			return networkPolicy("acsm_smoke", "acosmoke0001", "eth0", true, l)
		}
		return networkPolicy("acsm_smoke", "tap0", "acismoke0001", false, l)
	}
	a := persistentPoolAddresses(slot)
	table := fmt.Sprintf("acpn_%010d", slot)
	if outer {
		return poolPolicy(table, fmt.Sprintf("aco%010d", slot), "eth0", true, a, l)
	}
	return poolPolicy(table, "tap0", fmt.Sprintf("aci%010d", slot), false, a, l)
}

func expectedGuestLimitRules(l runtimeprofile.NetworkLimits) []string {
	return []string{
		fmt.Sprintf(`iifname "tap0" limit rate over %d bytes/second counter name egress_rate_drops drop`, l.EgressBytesPerSecond()),
		fmt.Sprintf(`iifname "tap0" limit rate over %d/second burst %d packets counter name egress_packet_drops drop`, l.EgressPacketsPerSecond, l.PacketBurst()),
		fmt.Sprintf(`iifname "tap0" ct state new limit rate over %d/second burst %d packets counter name conn_rate_drops drop`, l.NewConnectionsPerSecond, l.NewConnectionBurst()),
		fmt.Sprintf(`iifname "tap0" ct state new ct count over %d counter name conn_limit_drops drop`, l.MaxConnections),
		fmt.Sprintf(`oifname "tap0" limit rate over %d bytes/second counter name ingress_rate_drops drop`, l.IngressBytesPerSecond()),
	}
}

func TestGuestLimitsRenderedFromProfile(t *testing.T) {
	for _, l := range []runtimeprofile.NetworkLimits{testGuestLimits, tightGuestLimits} {
		want := expectedGuestLimitRules(l)
		for slot := 0; slot <= persistentNetworkSlots; slot++ {
			inner, outer := limitText(slot, l, false), limitText(slot, l, true)
			for _, rule := range want {
				if strings.Count(inner, rule) != 1 {
					t.Fatalf("slot %d: limit rule missing or duplicated: %s", slot, rule)
				}
			}
			for _, name := range limitCounters {
				if !strings.Contains(inner, "counter "+name+" { }") {
					t.Fatalf("slot %d: counter %s not declared", slot, name)
				}
				if strings.Contains(outer, name) {
					t.Fatalf("slot %d: host table carries limiter %s", slot, name)
				}
			}
			// The host namespace holds every tenant's table at once; a stateful
			// limiter there could be spent by another tenant's packets.
			if strings.Contains(outer, "limit rate") || strings.Contains(outer, "ct count") {
				t.Fatalf("slot %d: host table has a shared stateful limiter", slot)
			}
		}
	}
	if limitText(3, testGuestLimits, false) == limitText(3, tightGuestLimits, false) {
		t.Fatal("profile limits do not change the namespace policy (and so its digest)")
	}
	if limitText(3, testGuestLimits, true) != limitText(3, tightGuestLimits, true) {
		t.Fatal("host policy must not depend on guest limits")
	}
	// Incomplete or invalid limits can never render an unlimited table.
	for _, l := range []runtimeprofile.NetworkLimits{{}, {MaxConnections: 1}, {EgressKbps: -1}} {
		got := limitText(3, l, false)
		if !strings.Contains(got, "ct count over ") || !strings.Contains(got, "bytes/second counter name egress_rate_drops") {
			t.Fatalf("limits %+v rendered without limiters", l)
		}
		// Not merely present: an unusable set renders exactly the defaults,
		// never a zero ("over 0") or otherwise out-of-bounds limiter.
		if l != (runtimeprofile.NetworkLimits{}) && got != limitText(3, testGuestLimits, false) {
			t.Fatalf("invalid limits %+v did not fall back to the defaults", l)
		}
	}
	if limitText(3, runtimeprofile.NetworkLimits{}, false) != limitText(3, testGuestLimits, false) {
		t.Fatal("empty limits must render the defaults")
	}
	partial := runtimeprofile.NetworkLimits{EgressKbps: 2_000}
	if got := limitText(3, partial, false); !strings.Contains(got, "limit rate over 250000 bytes/second") || !strings.Contains(got, fmt.Sprintf("ct count over %d ", runtimeprofile.DefaultMaxConns)) {
		t.Fatal("partial limits must keep the set field and default the rest")
	}
}

// A hostile guest that exceeds any one limit is refused on every intended
// egress path, in every profile and slot, while traffic exactly at the limit is
// admitted. Only new flows are subject to the flow-rate and concurrency caps;
// the byte and packet limits bind every packet.
func TestHostileGuestEgressLimitsEveryProfileAndSlot(t *testing.T) {
	public := netip.MustParseAddr("93.184.216.34")
	for _, l := range []runtimeprofile.NetworkLimits{testGuestLimits, tightGuestLimits} {
		topologies := limitTopologies(t, l)
		host := hostTables(topologies)
		for _, g := range topologies {
			tables := hostView{tables: []nftTable{g.host}, routes: map[netip.Addr]string{}}
			if g.slot != 0 {
				tables = host
			}
			own := netip.MustParseAddr(g.a.GuestIP)
			at := func(dst string, proto string, port int, state string) nftPacket {
				return nftPacket{family: 4, mac: g.a.MAC, src: own, dst: netip.MustParseAddr(dst), proto: proto, dport: port, state: state,
					byteRate: l.EgressBytesPerSecond(), packetRate: l.EgressPacketsPerSecond, newRate: l.NewConnectionsPerSecond, concurrent: l.MaxConnections}
			}
			for _, state := range []string{"new", "established"} {
				for _, p := range []nftPacket{at("1.1.1.1", "udp", 53, state), at("1.1.1.1", "tcp", 53, state), at(public.String(), "tcp", 80, state), at(public.String(), "tcp", 443, state)} {
					if !guestEgress(t, g, tables, p) {
						t.Fatalf("slot %d: egress at the limit refused: %+v", g.slot, p)
					}
					for _, over := range []struct {
						name     string
						set      func(*nftPacket)
						newFlows bool // only refused for new flows
					}{
						{"bytes", func(q *nftPacket) { q.byteRate++ }, false},
						{"packets", func(q *nftPacket) { q.packetRate++ }, false},
						{"new-flow-rate", func(q *nftPacket) { q.newRate++ }, true},
						{"concurrent-flows", func(q *nftPacket) { q.concurrent++ }, true},
					} {
						q := p
						over.set(&q)
						want := over.newFlows && state != "new"
						if got := guestEgress(t, g, tables, q); got != want {
							t.Fatalf("slot %d %s %s over %s: admitted=%v want %v", g.slot, state, q.proto, over.name, got, want)
						}
						if !want {
							// The VM namespace table alone refuses it: the host has no limiter.
							q.iif, q.oif = "tap0", g.inner
							if admit(t, []nftTable{g.namespace}, q) {
								t.Fatalf("slot %d: namespace table admits over-limit %s", g.slot, over.name)
							}
						}
					}
				}
			}
			// Destinations that are refused anyway stay refused under load, and
			// local delivery to the gateway is still policed before input_guard.
			gw := nftPacket{family: 4, iif: "tap0", mac: g.a.MAC, src: own, dst: netip.MustParseAddr(g.a.Gateway), proto: "tcp", dport: 22, state: "new", byteRate: l.EgressBytesPerSecond() + 1}
			if g.namespace.evalChain(t, "ingress_guard", gw, 0) != "drop" {
				t.Fatalf("slot %d: over-limit traffic to the gateway is not policed at prerouting", g.slot)
			}
		}
	}
}

// Replies towards the guest are policed by the ingress byte limit; unsolicited
// inbound stays refused at any rate.
func TestHostileGuestIngressLimitEveryProfileAndSlot(t *testing.T) {
	public := netip.MustParseAddr("93.184.216.34")
	for _, l := range []runtimeprofile.NetworkLimits{testGuestLimits, tightGuestLimits} {
		for _, g := range limitTopologies(t, l) {
			own := netip.MustParseAddr(g.a.GuestIP)
			reply := nftPacket{family: 4, iif: g.inner, oif: "tap0", src: public, dst: own, proto: "tcp", dport: 443, state: "established", byteRate: l.IngressBytesPerSecond()}
			if !admit(t, []nftTable{g.namespace}, reply) {
				t.Fatalf("slot %d: reply at the ingress limit refused", g.slot)
			}
			reply.byteRate++
			if admit(t, []nftTable{g.namespace}, reply) {
				t.Fatalf("slot %d: reply over the ingress limit admitted", g.slot)
			}
			unsolicited := reply
			unsolicited.state, unsolicited.byteRate = "new", 0
			if admit(t, []nftTable{g.namespace}, unsolicited) {
				t.Fatalf("slot %d: unsolicited inbound admitted", g.slot)
			}
		}
	}
}

// Every limiter matches only the TAP (and, for flow limits, "ct state new"):
// no address family, address, MAC, protocol or port qualifier a hostile guest
// could step around with spoofed sources, extra flows, IPv6 or another
// protocol. Placement is checked against the netfilter hook order: egress
// policing at prerouting -300 runs after defragmentation (-400), so fragments
// are policed as reassembled packets, and before conntrack (-200), so policed
// packets never create conntrack state.
func TestGuestLimitRulesCannotBeEvaded(t *testing.T) {
	sources := []string{"10.252.0.6", "10.252.0.10", "10.253.0.1", "93.184.216.34", "0.0.0.0", "2001:db8::2", "fe80::1", "::"}
	destinations := []string{"1.1.1.1", "93.184.216.34", "10.0.0.1", "2001:db8::1", "ff02::2"}
	guardHeader := regexp.MustCompile(`chain ingress_guard \{ type filter hook prerouting priority (-?\d+);`)
	for _, l := range []runtimeprofile.NetworkLimits{testGuestLimits, tightGuestLimits} {
		for _, g := range limitTopologies(t, l) {
			text := limitText(g.slot, l, false)
			m := guardHeader.FindStringSubmatch(text)
			if m == nil {
				t.Fatalf("slot %d: ingress guard header", g.slot)
			}
			if prio, _ := strconv.Atoi(m[1]); prio <= -400 || prio >= -200 {
				t.Fatalf("slot %d: egress policing priority %d is not between defrag and conntrack", g.slot, prio)
			}
			// The spoof and IPv6 guards come first: a forged or IPv6 packet is
			// dropped and counted before it can reach (and spend) a limiter.
			lastGuard, firstLimiter := -1, -1
			for i, rule := range g.namespace.chains["ingress_guard"].rules {
				joined := strings.Join(rule, " ")
				if strings.Contains(joined, "spoof") || strings.Contains(joined, "ipv6_drops") {
					lastGuard = i
				}
				if firstLimiter < 0 && strings.Contains(joined, "limit rate") {
					firstLimiter = i
				}
			}
			if lastGuard < 0 || firstLimiter < 0 || lastGuard > firstLimiter {
				t.Fatalf("slot %d: spoof/IPv6 guard (rule %d) does not precede the limiters (rule %d)", g.slot, lastGuard, firstLimiter)
			}
			found := map[string]bool{}
			for _, name := range []string{"ingress_guard", "forward_guard"} {
				c := g.namespace.chains[name]
				jump, accept := -1, -1
				for i, rule := range c.rules {
					joined := strings.Join(rule, " ")
					if strings.Contains(joined, "jump guest_egress") {
						jump = i
					}
					if strings.Contains(joined, "established,related accept") {
						accept = i
					}
					if !strings.Contains(joined, "limit rate") && !strings.Contains(joined, "ct count") {
						continue
					}
					counter := rule[len(rule)-2]
					found[counter] = true
					for j := 0; j < len(rule); j++ {
						switch rule[j] {
						case "iifname", "oifname":
							if rule[j+1] != `"tap0"` {
								t.Fatalf("slot %d: limiter bound to %s", g.slot, rule[j+1])
							}
							j++
						case "ct":
							if rule[j+1] == "state" && rule[j+2] != "new" {
								t.Fatalf("slot %d: flow limiter scoped to %s", g.slot, rule[j+2])
							}
							if rule[j+1] == "count" {
								j += 3 // ct count over N
							} else {
								j += 2 // ct state new
							}
						case "limit":
							j = j + 3
							if j+1 < len(rule) && rule[j+1] == "bytes/second" {
								j++
							} else if j+1 < len(rule) && rule[j+1] == "burst" {
								j += 3
							}
						case "counter":
							j += 2
						case "drop":
						default:
							t.Fatalf("slot %d: limiter %s carries an evadable qualifier %q", g.slot, counter, rule[j])
						}
					}
					// Any family, source, MAC, protocol or port over the limit hits it.
					for _, src := range sources {
						for _, dst := range destinations {
							srcA, dstA := netip.MustParseAddr(src), netip.MustParseAddr(dst)
							if srcA.Is4() != dstA.Is4() {
								continue
							}
							family := 4
							if !srcA.Is4() {
								family = 6
							}
							for _, proto := range []string{"tcp", "udp", "icmp"} {
								for _, mac := range []string{g.a.MAC, "06:ff:ff:ff:ff:ff"} {
									p := nftPacket{family: family, iif: "tap0", oif: g.inner, mac: mac, src: srcA, dst: dstA, proto: proto, dport: 443, state: "new", byteRate: 1 << 40, packetRate: 1 << 40, newRate: 1 << 40, concurrent: 1 << 40}
									if strings.HasPrefix(joined, "oifname") {
										p.iif, p.oif = g.inner, "tap0"
									}
									if got := g.namespace.evalRule(t, name, rule, p); got != "drop" {
										t.Fatalf("slot %d: %s evaded by %s %s->%s %s mac %s", g.slot, counter, proto, src, dst, family6(family), mac)
									}
									p.byteRate, p.packetRate, p.newRate, p.concurrent = 0, 0, 0, 0
									if got := g.namespace.evalRule(t, name, rule, p); got != "" {
										t.Fatalf("slot %d: idle traffic hits %s", g.slot, counter)
									}
								}
							}
						}
					}
					if name == "forward_guard" && strings.HasPrefix(joined, "iifname") && jump >= 0 {
						t.Fatalf("slot %d: flow limiter %s after the egress allowlist jump", g.slot, counter)
					}
					if name == "forward_guard" && strings.HasPrefix(joined, "oifname") && accept >= 0 {
						t.Fatalf("slot %d: ingress limiter after the reply accept", g.slot)
					}
				}
				if name == "forward_guard" && (jump < 0 || accept < 0) {
					t.Fatalf("slot %d: forward guard lost its egress jump or reply accept", g.slot)
				}
			}
			for _, name := range limitCounters {
				if !found[name] {
					t.Fatalf("slot %d: limiter %s missing", g.slot, name)
				}
			}
			if len(found) != len(limitCounters) {
				t.Fatalf("slot %d: unexpected limiters %v", g.slot, found)
			}
			for name, c := range g.host.chains {
				for _, rule := range c.rules {
					if joined := strings.Join(rule, " "); strings.Contains(joined, "limit") || strings.Contains(joined, "ct count") {
						t.Fatalf("slot %d host chain %s: shared limiter %s", g.slot, name, joined)
					}
				}
			}
		}
	}
}

func family6(f int) string { return "ipv" + strconv.Itoa(f) }

// Limits are per guest: one tenant at many times its limits is refused while
// another tenant under its own limits is admitted, and the limiters live only
// in the per-VM namespace tables (a distinct kernel table per guest).
func TestGuestLimitsArePerTenant(t *testing.T) {
	topologies := limitTopologies(t, tightGuestLimits)
	host := hostTables(topologies)
	l := tightGuestLimits
	public := netip.MustParseAddr("93.184.216.34")
	for _, a := range topologies[1:] {
		b := topologies[a.slot%persistentNetworkSlots+1]
		hostile := nftPacket{family: 4, mac: a.a.MAC, src: netip.MustParseAddr(a.a.GuestIP), dst: public, proto: "tcp", dport: 443, state: "new", byteRate: 100 * l.EgressBytesPerSecond(), packetRate: 100 * l.EgressPacketsPerSecond, newRate: 100 * l.NewConnectionsPerSecond, concurrent: 100 * l.MaxConnections}
		quiet := nftPacket{family: 4, mac: b.a.MAC, src: netip.MustParseAddr(b.a.GuestIP), dst: public, proto: "tcp", dport: 443, state: "new", byteRate: l.EgressBytesPerSecond(), packetRate: l.EgressPacketsPerSecond, newRate: l.NewConnectionsPerSecond, concurrent: l.MaxConnections}
		if guestEgress(t, a, host, hostile) || !guestEgress(t, b, host, quiet) {
			t.Fatalf("slot %d over limit must not affect slot %d", a.slot, b.slot)
		}
		// The hostile tenant cannot borrow the other tenant's limiter by
		// claiming its source address: the spoof guard refuses it first.
		spoofed := hostile
		spoofed.src, spoofed.byteRate, spoofed.packetRate, spoofed.newRate, spoofed.concurrent = netip.MustParseAddr(b.a.GuestIP), 0, 0, 0, 0
		if guestEgress(t, a, host, spoofed) {
			t.Fatalf("slot %d spoofing slot %d admitted", a.slot, b.slot)
		}
	}
}

// The interpreter refuses limiter forms it does not model.
func TestGuestLimitInterpreterFailsClosed(t *testing.T) {
	for _, rule := range []string{
		`iifname "tap0" limit rate 10/second drop`,
		`iifname "tap0" limit rate over 5 kbytes/second drop`,
		`iifname "tap0" limit rate over 10/minute burst 5 packets drop`,
		`iifname "tap0" ct count 10 drop`,
		`iifname "tap0" meter m { ip saddr limit rate over 1/second } drop`,
	} {
		text := "table inet probe {\n chain c { type filter hook prerouting priority -300; policy accept;\n " + rule + "\n }\n}\n"
		r := &nftRecorder{}
		func() {
			defer func() {
				if v := recover(); v != nil && v != r {
					panic(v)
				}
			}()
			tb := parseNftTable(r, text)
			admit(r, []nftTable{tb}, nftPacket{family: 4, iif: "tap0", byteRate: 1 << 40, packetRate: 1 << 40, concurrent: 1 << 40})
		}()
		if r.message == "" {
			t.Fatalf("unmodelled limiter accepted: %s", rule)
		}
	}
}
