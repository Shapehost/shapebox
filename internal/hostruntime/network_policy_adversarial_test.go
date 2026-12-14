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

// M7-03 hostile-guest network policy coverage at the rule-generation level.
//
// The generated nftables text is parsed and evaluated by a deliberately small
// interpreter for exactly the expression forms the generator emits. Any token the
// interpreter does not understand fails the test, so a policy change cannot
// silently escape these assertions. This proves the intended rule semantics only;
// kernel enforcement is proven separately by the Linux nftables test and by the
// lab smoke probes.

type nftPacket struct {
	family   int    // 4 or 6
	iif, oif string // oif is empty for packets delivered locally (input hook)
	mac      string
	src, dst netip.Addr
	proto    string // tcp, udp, icmp
	dport    int
	state    string // new, established

	// IPv4 header as the guard sees it after conntrack defragmentation:
	// fragOff is the 16-bit flags/offset field (0x4000 DF, 0x2000 MF, low 13
	// bits the offset); ihl is the header length in 32-bit words, zero
	// meaning 5 (no options).
	fragOff uint16
	ihl     int

	// Offered load of the guest aggregate this packet belongs to, in the
	// direction of the packet (a steady-state model of nftables limiters: a
	// "limit rate over N" matches when the offered rate exceeds N, and
	// "ct count over N" when the guest's tracked flows including this one exceed
	// N). Zero means idle, so isolation tests are unaffected by limits.
	byteRate, packetRate, newRate, concurrent int64
}

// nftFailer is the subset of testing.TB the interpreter needs; a recorder lets
// the fail-closed test observe a refusal without failing itself.
type nftFailer interface {
	Helper()
	Fatalf(format string, args ...any)
}

type nftChain struct {
	name, hook string
	priority   int
	policy     string
	rules      [][]string
}
type nftTable struct {
	family string
	name   string
	sets   map[string][]netip.Prefix
	chains map[string]*nftChain
	counts map[string]uint64 // optional trace of named counter statements
}

var nftChainPattern = regexp.MustCompile(`(?s)chain ([a-z_0-9]+) \{(.*?)(?:\n \}|; \})`)
var nftSetPattern = regexp.MustCompile(`set ([a-z0-9_]+) \{ type ipv4_addr; flags interval; elements = \{ ([^}]*) \} \}`)
var nftBracePattern = regexp.MustCompile(`\{\s*([^{}]*?)\s*\}`)

func parseNftTable(t nftFailer, text string) nftTable {
	t.Helper()
	header := regexp.MustCompile(`^table (inet|arp) ([a-z0-9_]+) \{`).FindStringSubmatch(text)
	if header == nil {
		t.Fatalf("unrecognized table header: %q", text[:min(len(text), 80)])
	}
	table := nftTable{family: header[1], name: header[2], sets: map[string][]netip.Prefix{}, chains: map[string]*nftChain{}}
	for _, m := range nftSetPattern.FindAllStringSubmatch(text, -1) {
		for _, element := range strings.Split(m[2], ",") {
			p, e := netip.ParsePrefix(strings.TrimSpace(element))
			if e != nil {
				t.Fatalf("set %s element %q: %v", m[1], element, e)
			}
			table.sets[m[1]] = append(table.sets[m[1]], p)
		}
	}
	for _, m := range nftChainPattern.FindAllStringSubmatch(text, -1) {
		c := &nftChain{name: m[1]}
		body := nftBracePattern.ReplaceAllStringFunc(m[2], func(s string) string {
			inner := nftBracePattern.FindStringSubmatch(s)[1]
			return "{" + strings.ReplaceAll(strings.ReplaceAll(inner, " ", ""), "\t", "") + "}"
		})
		for _, statement := range strings.FieldsFunc(body, func(r rune) bool { return r == '\n' || r == ';' }) {
			fields := strings.Fields(statement)
			switch {
			case len(fields) == 0:
			case fields[0] == "type":
				if len(fields) < 6 || fields[2] != "hook" || fields[4] != "priority" {
					t.Fatalf("chain %s: unrecognized base chain header %q", c.name, statement)
				}
				c.hook = fields[3]
				priority, e := strconv.Atoi(fields[5])
				if named, ok := map[string]int{"raw": -300, "mangle": -150, "dstnat": -100, "filter": 0, "security": 50, "srcnat": 100}[fields[5]]; ok {
					priority, e = named, nil
				}
				if e != nil {
					t.Fatalf("chain %s: unrecognized priority %q", c.name, statement)
				}
				c.priority = priority
			case fields[0] == "policy":
				c.policy = fields[1]
			default:
				c.rules = append(c.rules, fields)
			}
		}
		if _, dup := table.chains[c.name]; dup {
			t.Fatalf("duplicate chain %s", c.name)
		}
		table.chains[c.name] = c
	}
	if len(table.chains) == 0 {
		t.Fatalf("no chains parsed")
	}
	return table
}

// verdict is accept, drop, jump:<chain>, or "" (continue). masquerade is a
// terminal accept in a nat chain.
func (tb nftTable) evalRule(t nftFailer, chain string, rule []string, p nftPacket) string {
	t.Helper()
	unquote := func(s string) string { return strings.Trim(s, `"`) }
	addr := func(field string) netip.Addr {
		a, e := netip.ParseAddr(field)
		if e != nil {
			t.Fatalf("%s: unparsable address %q in %v", chain, field, rule)
		}
		return a
	}
	ports := func(field string) []int {
		var out []int
		for _, v := range strings.Split(strings.Trim(field, "{}"), ",") {
			n, e := strconv.Atoi(v)
			if e != nil {
				t.Fatalf("%s: unparsable port %q in %v", chain, field, rule)
			}
			out = append(out, n)
		}
		return out
	}
	contains := func(list []int, v int) bool {
		for _, x := range list {
			if x == v {
				return true
			}
		}
		return false
	}
	number := func(field string) int64 {
		n, e := strconv.ParseInt(field, 10, 64)
		if e != nil || n <= 0 {
			t.Fatalf("%s: unparsable limit %q in %v", chain, field, rule)
		}
		return n
	}
	newOnly := false // a preceding "ct state new" selects the new-flow rate
	for i := 0; i < len(rule); {
		f := rule[i]
		switch f {
		case "limit":
			if i+4 >= len(rule) || rule[i+1] != "rate" || rule[i+2] != "over" {
				t.Fatalf("%s: unsupported limit form %v", chain, rule)
			}
			if rule[i+4] == "bytes/second" {
				if p.byteRate <= number(rule[i+3]) {
					return ""
				}
				i += 5
				continue
			}
			if !strings.HasSuffix(rule[i+3], "/second") || rule[i+4] != "burst" || i+6 >= len(rule) || rule[i+6] != "packets" {
				t.Fatalf("%s: unsupported limit form %v", chain, rule)
			}
			limit := number(strings.TrimSuffix(rule[i+3], "/second"))
			number(rule[i+5])
			rate := p.packetRate
			if newOnly {
				rate = p.newRate
			}
			if rate <= limit {
				return ""
			}
			i += 7
		case "iifname", "oifname":
			got := p.iif
			if f == "oifname" {
				got = p.oif
			}
			if got != unquote(rule[i+1]) {
				return ""
			}
			i += 2
		case "ether":
			if rule[i+1] != "saddr" {
				t.Fatalf("%s: unsupported ether match %v", chain, rule)
			}
			if rule[i+2] == "!=" {
				if p.mac == rule[i+3] {
					return ""
				}
				i += 4
			} else {
				if p.mac != rule[i+2] {
					return ""
				}
				i += 3
			}
		case "meta":
			if rule[i+1] != "nfproto" {
				t.Fatalf("%s: unsupported meta match %v", chain, rule)
			}
			want := map[string]int{"ipv4": 4, "ipv6": 6}[rule[i+2]]
			if want == 0 {
				t.Fatalf("%s: unsupported nfproto %v", chain, rule)
			}
			if p.family != want {
				return ""
			}
			i += 3
		case "ip":
			// Any ip header match implies an IPv4 packet in the inet family.
			if p.family != 4 {
				return ""
			}
			if rule[i+1] == "frag-off" || rule[i+1] == "hdrlength" {
				// ip frag-off & <mask> != 0 | ip hdrlength != <n>
				value := int64(p.fragOff)
				j := i + 2
				if rule[i+1] == "frag-off" {
					if j+1 >= len(rule) || rule[j] != "&" {
						t.Fatalf("%s: unsupported frag-off match %v", chain, rule)
					}
					mask, e := strconv.ParseUint(rule[j+1], 0, 16)
					if e != nil {
						t.Fatalf("%s: unparsable mask in %v", chain, rule)
					}
					value &= int64(mask)
					j += 2
				} else {
					value = int64(p.ihl)
					if value == 0 {
						value = 5
					}
				}
				if j+1 >= len(rule) || rule[j] != "!=" {
					t.Fatalf("%s: unsupported %s match %v", chain, rule[i+1], rule)
				}
				want, e := strconv.ParseInt(rule[j+1], 0, 64)
				if e != nil {
					t.Fatalf("%s: unparsable value in %v", chain, rule)
				}
				if value == want {
					return ""
				}
				i = j + 2
				continue
			}
			field := p.src
			switch rule[i+1] {
			case "saddr":
			case "daddr":
				field = p.dst
			default:
				t.Fatalf("%s: unsupported ip match %v", chain, rule)
			}
			negate := rule[i+2] == "!="
			value := rule[i+2]
			step := 3
			if negate {
				value = rule[i+3]
				step = 4
			}
			var match bool
			if strings.HasPrefix(value, "@") {
				set, ok := tb.sets[value[1:]]
				if !ok {
					t.Fatalf("%s: unknown set %s", chain, value)
				}
				for _, prefix := range set {
					match = match || prefix.Contains(field)
				}
			} else {
				match = addr(value) == field
			}
			if match == negate {
				return ""
			}
			i += step
		case "tcp", "udp":
			if rule[i+1] != "dport" {
				t.Fatalf("%s: unsupported %s match %v", chain, f, rule)
			}
			if p.proto != f || !contains(ports(rule[i+2]), p.dport) {
				return ""
			}
			i += 3
		case "ct":
			if rule[i+1] == "count" {
				if rule[i+2] != "over" {
					t.Fatalf("%s: unsupported ct count %v", chain, rule)
				}
				if p.concurrent <= number(rule[i+3]) {
					return ""
				}
				i += 4
				continue
			}
			if rule[i+1] != "state" {
				t.Fatalf("%s: unsupported ct match %v", chain, rule)
			}
			newOnly = rule[i+2] == "new"
			states := strings.Split(rule[i+2], ",")
			ok := false
			for _, s := range states {
				ok = ok || s == p.state
			}
			if !ok {
				return ""
			}
			i += 3
		case "counter":
			i++
			if i+1 < len(rule) && rule[i] == "name" {
				if tb.counts != nil {
					tb.counts[rule[i+1]]++
				}
				i += 2
			}
		case "accept", "drop", "masquerade":
			if i != len(rule)-1 {
				t.Fatalf("%s: verdict before end of rule %v", chain, rule)
			}
			if f == "masquerade" {
				return "accept"
			}
			return f
		case "jump":
			if i != len(rule)-2 {
				t.Fatalf("%s: jump before end of rule %v", chain, rule)
			}
			return "jump:" + rule[i+1]
		default:
			t.Fatalf("%s: interpreter does not understand %q in %v", chain, f, rule)
		}
	}
	return "" // match-only rule (none are emitted today)
}

// evalChain returns accept/drop for a base chain, following jumps.
func (tb nftTable) evalChain(t nftFailer, name string, p nftPacket, depth int) string {
	t.Helper()
	if depth > 4 {
		t.Fatalf("jump depth exceeded")
	}
	c, ok := tb.chains[name]
	if !ok {
		t.Fatalf("unknown chain %s", name)
	}
	for _, rule := range c.rules {
		v := tb.evalRule(t, name, rule, p)
		switch {
		case v == "":
		case strings.HasPrefix(v, "jump:"):
			if r := tb.evalChain(t, v[5:], p, depth+1); r != "" {
				return r
			}
		default:
			return v
		}
	}
	if depth > 0 {
		return "" // return to the caller
	}
	if c.policy != "accept" && c.policy != "drop" {
		t.Fatalf("base chain %s has policy %q", name, c.policy)
	}
	return c.policy
}

// admit evaluates a packet through every base chain of every table in one
// network namespace in hook order. Any drop is final.
func admit(t nftFailer, tables []nftTable, p nftPacket) bool {
	t.Helper()
	hooks := []string{"prerouting", "forward", "postrouting"}
	if p.oif == "" {
		hooks = []string{"prerouting", "input"}
	}
	for _, hook := range hooks {
		for _, tb := range tables {
			for _, c := range tb.chains {
				if c.hook != hook {
					continue
				}
				if tb.evalChain(t, c.name, p, 0) == "drop" {
					return false
				}
			}
		}
	}
	return true
}

type guestTopology struct {
	slot                 int
	a                    poolAddresses
	inner, outer, uplink string
	namespace, host      nftTable
}

func poolTopology(t *testing.T, slot int) guestTopology {
	t.Helper()
	return poolTopologyLimits(t, slot, testGuestLimits)
}

func poolTopologyLimits(t *testing.T, slot int, limits runtimeprofile.NetworkLimits) guestTopology {
	t.Helper()
	a := persistentPoolAddresses(slot)
	g := guestTopology{slot: slot, a: a, inner: fmt.Sprintf("aci%010d", slot), outer: fmt.Sprintf("aco%010d", slot), uplink: "eth0"}
	table := fmt.Sprintf("acpn_%010d", slot)
	g.namespace = parseNftTable(t, poolPolicy(table, "tap0", g.inner, false, a, limits))
	g.host = parseNftTable(t, poolPolicy(table, g.outer, g.uplink, true, a, limits))
	return g
}

func smokeTopology(t *testing.T) guestTopology {
	t.Helper()
	return smokeTopologyLimits(t, testGuestLimits)
}

func smokeTopologyLimits(t *testing.T, limits runtimeprofile.NetworkLimits) guestTopology {
	t.Helper()
	a := poolAddresses{PersistentNetworkConfig: PersistentNetworkConfig{GuestIP: "10.250.0.2", Gateway: "10.250.0.1", MAC: "06:00:0a:fa:00:02"}, HostIP: "10.251.0.1", PeerIP: "10.251.0.2", GuestSubnet: "10.250.0.0/30", TransitSubnet: "10.251.0.0/30"}
	g := guestTopology{a: a, inner: "acismoke0001", outer: "acosmoke0001", uplink: "eth0"}
	g.namespace = parseNftTable(t, networkPolicy("acsm_smoke", "tap0", g.inner, false, limits))
	g.host = parseNftTable(t, networkPolicy("acsm_smoke", g.outer, g.uplink, true, limits))
	return g
}

func allTopologies(t *testing.T) []guestTopology {
	out := []guestTopology{smokeTopology(t)}
	for slot := 1; slot <= persistentNetworkSlots; slot++ {
		out = append(out, poolTopology(t, slot))
	}
	return out
}

// guestEgress models a guest-originated packet: it must pass the per-VM
// namespace (tap0 -> inner veth, or local delivery to the gateway) and then the
// host namespace where every slot's table is loaded simultaneously.
func guestEgress(t *testing.T, g guestTopology, host hostView, p nftPacket) bool {
	t.Helper()
	p.iif = "tap0"
	local := p.family == 4 && (p.dst == netip.MustParseAddr(g.a.Gateway) || p.dst == netip.MustParseAddr(g.a.PeerIP))
	if p.family == 6 {
		local = p.dst.IsLinkLocalUnicast() || p.dst.IsLinkLocalMulticast() || p.dst.IsInterfaceLocalMulticast()
	}
	if local {
		p.oif = ""
		return admit(t, []nftTable{g.namespace}, p)
	}
	p.oif = g.inner
	if !admit(t, []nftTable{g.namespace}, p) {
		return false
	}
	p.iif, p.mac = g.outer, "" // routed hop: new link-layer header on the veth
	p.oif = g.uplink
	if route, ok := host.routes[p.dst]; ok && p.family == 4 {
		p.oif = route
	}
	if p.dst == netip.MustParseAddr(g.a.HostIP) {
		p.oif = ""
	}
	return admit(t, host.tables, p)
}

// hostView is the host namespace: every slot's host table loaded at once, plus
// the routing decision for addresses the host owns ("" = local delivery) or
// routes to a tenant veth.
type hostView struct {
	tables []nftTable
	routes map[netip.Addr]string
}

func hostTables(topologies []guestTopology) hostView {
	v := hostView{routes: map[netip.Addr]string{netip.MustParseAddr("192.0.2.10"): "", netip.MustParseAddr("127.0.0.1"): ""}}
	for _, g := range topologies[1:] { // the pool slots coexist on one host
		v.tables = append(v.tables, g.host)
		v.routes[netip.MustParseAddr(g.a.GuestIP)] = g.outer
		v.routes[netip.MustParseAddr(g.a.Gateway)] = g.outer
		v.routes[netip.MustParseAddr(g.a.PeerIP)] = g.outer
		v.routes[netip.MustParseAddr(g.a.HostIP)] = ""
	}
	return v
}

func TestHostileGuestIPv4PolicyEveryProfileAndSlot(t *testing.T) {
	topologies := allTopologies(t)
	host := hostTables(topologies)
	public := netip.MustParseAddr("93.184.216.34")
	for _, g := range topologies {
		name := "smoke"
		tables := hostView{tables: []nftTable{g.host}, routes: map[netip.Addr]string{}}
		if g.slot != 0 {
			name = "slot" + strconv.Itoa(g.slot)
			tables = host
		}
		t.Run(name, func(t *testing.T) {
			own := netip.MustParseAddr(g.a.GuestIP)
			pkt := func(dst string, proto string, port int) nftPacket {
				return nftPacket{family: 4, mac: g.a.MAC, src: own, dst: netip.MustParseAddr(dst), proto: proto, dport: port, state: "new"}
			}
			allowed := []nftPacket{
				pkt("1.1.1.1", "udp", 53), pkt("1.1.1.1", "tcp", 53),
				pkt(public.String(), "tcp", 80), pkt(public.String(), "tcp", 443),
			}
			for _, p := range allowed {
				if !guestEgress(t, g, tables, p) {
					t.Fatalf("intended egress refused: %+v", p)
				}
			}
			denied := map[string]nftPacket{
				"dns-other-resolver":     pkt("8.8.8.8", "udp", 53),
				"dns-other-resolver-tcp": pkt("8.8.8.8", "tcp", 53),
				"ssh-public":             pkt(public.String(), "tcp", 22),
				"smtp-public":            pkt(public.String(), "tcp", 25),
				"quic-public":            pkt(public.String(), "udp", 443),
				"icmp-public":            pkt(public.String(), "icmp", 0),
				"resolver-other-port":    pkt("1.1.1.1", "tcp", 443-1),
				"metadata-aws":           pkt("169.254.169.254", "tcp", 80),
				"metadata-alibaba":       pkt("100.100.100.200", "tcp", 80),
				"loopback":               pkt("127.0.0.1", "tcp", 80),
				"rfc1918-10":             pkt("10.0.0.1", "tcp", 443),
				"rfc1918-172":            pkt("172.16.0.1", "tcp", 443),
				"rfc1918-192":            pkt("192.168.1.1", "tcp", 443),
				"multicast":              pkt("224.0.0.251", "udp", 5353),
				"broadcast":              pkt("255.255.255.255", "udp", 67),
				"documentation":          pkt("192.0.2.10", "tcp", 443),
				"gateway-dns":            pkt(g.a.Gateway, "udp", 53),
				"gateway-http":           pkt(g.a.Gateway, "tcp", 80),
				"transit-host":           pkt(g.a.HostIP, "tcp", 443),
				"transit-peer":           pkt(g.a.PeerIP, "tcp", 443),
			}
			for _, other := range topologies[1:] {
				if other.slot == g.slot {
					continue
				}
				denied["tenant-guest-"+strconv.Itoa(other.slot)] = pkt(other.a.GuestIP, "tcp", 443)
				denied["tenant-gateway-"+strconv.Itoa(other.slot)] = pkt(other.a.Gateway, "tcp", 80)
				denied["tenant-host-"+strconv.Itoa(other.slot)] = pkt(other.a.HostIP, "tcp", 443)
			}
			for label, p := range denied {
				if guestEgress(t, g, tables, p) {
					t.Fatalf("%s admitted: %+v", label, p)
				}
			}
			// Anti-spoofing: the allowed flow with any forged source IP or MAC.
			spoofs := []nftPacket{}
			for _, src := range []string{"0.0.0.0", g.a.Gateway, g.a.HostIP, "10.252.0.250", "169.254.169.254", public.String()} {
				p := pkt(public.String(), "tcp", 443)
				p.src = netip.MustParseAddr(src)
				spoofs = append(spoofs, p)
			}
			for _, other := range topologies[1:] {
				if other.slot != g.slot {
					p := pkt(public.String(), "tcp", 443)
					p.src = netip.MustParseAddr(other.a.GuestIP)
					spoofs = append(spoofs, p)
					p = pkt(public.String(), "tcp", 443)
					p.mac = other.a.MAC
					if p.mac != g.a.MAC {
						spoofs = append(spoofs, p)
					}
				}
			}
			for _, mac := range []string{"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "06:00:0a:fa:00:03"} {
				p := pkt(public.String(), "tcp", 443)
				p.mac = mac
				spoofs = append(spoofs, p)
			}
			for _, p := range spoofs {
				if guestEgress(t, g, tables, p) {
					t.Fatalf("spoofed packet admitted: %+v", p)
				}
			}
		})
	}
}

func TestHostileGuestIPv6DeniedEveryProfileAndSlot(t *testing.T) {
	topologies := allTopologies(t)
	host := hostTables(topologies)
	destinations := []string{
		"fe80::1",          // link-local gateway/host services
		"ff02::1",          // all-nodes (RA/NDP replies)
		"ff02::2",          // all-routers (router solicitation, rogue RA)
		"ff02::16",         // MLDv2 reports
		"ff02::1:ff00:1",   // solicited-node (NDP)
		"ff01::1",          // interface-local multicast
		"::1",              // loopback
		"fd00:ec2::254",    // IPv6 instance metadata
		"2001:db8::1",      // documentation/global
		"2606:4700::1111",  // public resolver
		"::ffff:1.1.1.1",   // IPv4-mapped
		"64:ff9b::101:101", // NAT64 well-known prefix
		"2002:101:101::1",  // 6to4
	}
	for _, g := range topologies {
		tables := hostView{tables: []nftTable{g.host}, routes: map[netip.Addr]string{}}
		if g.slot != 0 {
			tables = host
		}
		for _, dst := range destinations {
			for _, src := range []string{"::", "fe80::4:ff:fe00:2", "2001:db8::2"} {
				for _, proto := range []string{"tcp", "udp", "icmp"} {
					for _, mac := range []string{g.a.MAC, "02:00:00:00:00:99"} {
						p := nftPacket{family: 6, mac: mac, src: netip.MustParseAddr(src), dst: netip.MustParseAddr(dst), proto: proto, dport: 443, state: "new"}
						if guestEgress(t, g, tables, p) {
							t.Fatalf("slot %d: IPv6 admitted: %+v", g.slot, p)
						}
						// Defense in depth: the host table alone also refuses IPv6 from the veth.
						p.iif, p.mac, p.oif = g.outer, "", g.uplink
						if admit(t, []nftTable{g.host}, p) {
							t.Fatalf("slot %d: host table admitted IPv6 from guest veth: %+v", g.slot, p)
						}
						p.oif = ""
						if admit(t, []nftTable{g.host}, p) {
							t.Fatalf("slot %d: host table delivered IPv6 locally: %+v", g.slot, p)
						}
					}
				}
			}
		}
	}
}

// Inbound: nothing reaches a guest unless it is a reply, and no tenant can reach
// another tenant through the host even by spoofing a reply state.
func TestHostileGuestInboundAndInterTenantIsolation(t *testing.T) {
	topologies := allTopologies(t)
	host := hostTables(topologies)
	public := netip.MustParseAddr("93.184.216.34")
	for _, g := range topologies[1:] {
		own := netip.MustParseAddr(g.a.GuestIP)
		for _, state := range []string{"new", "established"} {
			inbound := nftPacket{family: 4, iif: g.uplink, oif: g.outer, src: public, dst: own, proto: "tcp", dport: 22, state: state}
			if got := admit(t, host.tables, inbound); got != (state == "established") {
				t.Fatalf("slot %d: host forward of %s inbound = %v", g.slot, state, got)
			}
			inner := nftPacket{family: 4, iif: g.inner, oif: "tap0", src: public, dst: own, proto: "tcp", dport: 22, state: state}
			if got := admit(t, []nftTable{g.namespace}, inner); got != (state == "established") {
				t.Fatalf("slot %d: namespace forward of %s inbound = %v", g.slot, state, got)
			}
		}
		for _, other := range topologies[1:] {
			if other.slot == g.slot {
				continue
			}
			// Even an "established" packet from tenant g toward tenant other's veth is
			// refused at the host: guest_egress drops 10/8 before the reply rule applies.
			for _, state := range []string{"new", "established"} {
				p := nftPacket{family: 4, iif: g.outer, oif: other.outer, src: own, dst: netip.MustParseAddr(other.a.GuestIP), proto: "tcp", dport: 443, state: state}
				if admit(t, host.tables, p) {
					t.Fatalf("slot %d reached slot %d (%s)", g.slot, other.slot, state)
				}
			}
		}
	}
}

// Each layer refuses guest IPv6 on its own: the counted prerouting drop (the
// lab ipv6_drops evidence), the input and forward guards, and the egress
// allowlist. Removing any one layer must fail this test even though the others
// would still drop the packet.
func TestHostileGuestIPv6EveryLayerIndependentlyRefuses(t *testing.T) {
	for _, g := range allTopologies(t) {
		for _, side := range []struct {
			name  string
			table nftTable
			iif   string
		}{{"namespace", g.namespace, "tap0"}, {"host", g.host, g.outer}} {
			for _, proto := range []string{"tcp", "udp", "icmp"} {
				p := nftPacket{family: 6, iif: side.iif, mac: g.a.MAC, src: netip.MustParseAddr("2001:db8::2"), dst: netip.MustParseAddr("2001:db8::1"), proto: proto, dport: 443, state: "new"}
				if got := side.table.evalChain(t, "ingress_guard", p, 0); got != "drop" {
					t.Fatalf("slot %d %s: prerouting does not drop IPv6 %s (%s)", g.slot, side.name, proto, got)
				}
				for _, chain := range []string{"input_guard", "forward_guard"} {
					q := p
					if chain == "forward_guard" {
						q.oif = g.inner
						if side.name == "host" {
							q.oif = g.uplink
						}
					}
					if got := side.table.evalChain(t, chain, q, 0); got != "drop" {
						t.Fatalf("slot %d %s: %s does not drop IPv6 %s (%s)", g.slot, side.name, chain, proto, got)
					}
				}
				if got := side.table.evalChain(t, "guest_egress", p, 1); got == "accept" {
					t.Fatalf("slot %d %s: egress allowlist accepts IPv6 %s", g.slot, side.name, proto)
				}
			}
		}
	}
}

// The counted prerouting guard alone refuses forged IPv4 sources and, in the VM
// namespace, forged MACs. Lab evidence relies on these counters, so a later
// layer silently compensating for a weakened guard is still a failure.
func TestHostileGuestSpoofGuardIndependentlyRefuses(t *testing.T) {
	for _, g := range allTopologies(t) {
		good := nftPacket{family: 4, mac: g.a.MAC, src: netip.MustParseAddr(g.a.GuestIP), dst: netip.MustParseAddr("93.184.216.34"), proto: "tcp", dport: 443, state: "new"}
		for _, side := range []struct {
			name  string
			table nftTable
			iif   string
		}{{"namespace", g.namespace, "tap0"}, {"host", g.host, g.outer}} {
			p := good
			p.iif = side.iif
			if side.name == "host" {
				p.mac = ""
			}
			if got := side.table.evalChain(t, "ingress_guard", p, 0); got != "accept" {
				t.Fatalf("slot %d %s: guard refuses the legitimate source (%s)", g.slot, side.name, got)
			}
			for _, src := range []string{"0.0.0.0", "10.252.0.250", g.a.Gateway, g.a.HostIP, "93.184.216.34"} {
				q := p
				q.src = netip.MustParseAddr(src)
				if got := side.table.evalChain(t, "ingress_guard", q, 0); got != "drop" {
					t.Fatalf("slot %d %s: guard admits forged source %s (%s)", g.slot, side.name, src, got)
				}
			}
		}
		p := good
		p.iif = "tap0"
		for _, mac := range []string{"02:00:00:00:00:01", "ff:ff:ff:ff:ff:ff"} {
			p.mac = mac
			if got := g.namespace.evalChain(t, "ingress_guard", p, 0); got != "drop" {
				t.Fatalf("slot %d: guard admits forged MAC %s (%s)", g.slot, mac, got)
			}
		}
	}
}

// Structural invariants that the interpreter relies on and that a reviewer can
// check against the kernel listing.
func TestHostilePolicyStructureEveryProfileAndSlot(t *testing.T) {
	seenGuest := map[string]int{}
	seenMAC := map[string]int{}
	var subnets []netip.Prefix
	for _, g := range allTopologies(t) {
		for _, tb := range []nftTable{g.namespace, g.host} {
			guard := tb.chains["ingress_guard"]
			if guard == nil || guard.hook != "prerouting" || guard.policy != "accept" {
				t.Fatalf("slot %d: ingress guard missing or misplaced", g.slot)
			}
			for name, c := range tb.chains {
				for _, rule := range c.rules {
					joined := strings.Join(rule, " ")
					if strings.Contains(joined, "ip6") || (strings.Contains(joined, "nfproto ipv6") && rule[len(rule)-1] != "drop") {
						t.Fatalf("slot %d chain %s: IPv6 rule that is not a drop: %s", g.slot, name, joined)
					}
				}
			}
			denied := tb.sets["denied4"]
			for _, must := range []string{"10.252.0.0/24", "10.253.0.0/24", "10.250.0.0/30", "10.251.0.0/30", "169.254.169.254/32", "100.100.100.200/32", "127.0.0.0/8", "0.0.0.0/8", "255.255.255.255/32"} {
				p := netip.MustParsePrefix(must)
				covered := false
				for _, d := range denied {
					covered = covered || (d.Bits() <= p.Bits() && d.Contains(p.Addr()))
				}
				if !covered {
					t.Fatalf("slot %d: %s not covered by denied4", g.slot, must)
				}
			}
		}
		for _, c := range g.namespace.chains {
			if c.hook == "input" || c.hook == "forward" {
				if c.policy != "drop" {
					t.Fatalf("slot %d: namespace %s hook does not fail closed", g.slot, c.hook)
				}
			}
		}
		if g.slot != 0 {
			seenGuest[g.a.GuestIP]++
			seenMAC[g.a.MAC]++
			subnets = append(subnets, netip.MustParsePrefix(g.a.GuestSubnet), netip.MustParsePrefix(g.a.TransitSubnet))
			if persistentSpoofIP(g.slot) == g.a.GuestIP {
				t.Fatalf("slot %d spoof probe uses its own address", g.slot)
			}
		}
	}
	for k, n := range seenGuest {
		if n != 1 {
			t.Fatalf("guest address %s shared by %d slots", k, n)
		}
	}
	for k, n := range seenMAC {
		if n != 1 {
			t.Fatalf("guest MAC %s shared by %d slots", k, n)
		}
	}
	for i := range subnets {
		for j := i + 1; j < len(subnets); j++ {
			if subnets[i].Overlaps(subnets[j]) {
				t.Fatalf("slot subnets overlap: %s %s", subnets[i], subnets[j])
			}
		}
	}
}

// The interpreter must reject rule forms it does not model, so it cannot be
// silently bypassed by a generator change.
func TestHostilePolicyInterpreterFailsClosedOnUnknownSyntax(t *testing.T) {
	text := "table inet probe {\n chain c { type filter hook input priority 0; policy drop;\n iifname \"tap0\" ip6 daddr ::1 accept\n }\n}\n"
	r := &nftRecorder{}
	func() {
		defer func() {
			if v := recover(); v != nil && v != r {
				panic(v)
			}
		}()
		tb := parseNftTable(r, text)
		admit(r, []nftTable{tb}, nftPacket{family: 6, iif: "tap0", dst: netip.MustParseAddr("::1")})
	}()
	if !strings.Contains(r.message, `does not understand "ip6"`) {
		t.Fatalf("unknown ip6 expression was not refused: %q", r.message)
	}
}

type nftRecorder struct{ message string }

func (r *nftRecorder) Helper() {}
func (r *nftRecorder) Fatalf(format string, args ...any) {
	r.message = fmt.Sprintf(format, args...)
	panic(r)
}
