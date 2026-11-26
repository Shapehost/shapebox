package hostruntime

import (
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// SEC-06 hostile-guest IPv4 hardening at the rule-generation level: the ARP
// guard (guestARPPolicy), the fragment and IPv4-option drops in the counted
// prerouting guard, and the one-transaction namespace ruleset. Like the other
// adversarial tests, the generated text is evaluated by a fail-closed
// interpreter; kernel enforcement is TestPoolPolicyKernelHostileGuest (opt-in,
// privileged runner).

// arpFrame is an Ethernet/IPv4 ARP packet as the arp-family input hook sees
// it. A legitimate frame from the guest is htype 1, ptype 0x0800, hlen 6,
// plen 4, operation request (1) or reply (2), sender the guest's own MAC/IP.
type arpFrame struct {
	iif                      string
	src                      string // Ethernet source address
	htype, ptype, hlen, plen int
	op                       int
	sha                      string
	spa                      netip.Addr
}

func guestARP(a poolAddresses, op int) arpFrame {
	return arpFrame{iif: "tap0", src: a.MAC, htype: 1, ptype: 0x0800, hlen: 6, plen: 4, op: op, sha: a.MAC, spa: netip.MustParseAddr(a.GuestIP)}
}

// evalARP evaluates the arp table's input base chain. Any token it does not
// model fails the test.
func (tb nftTable) evalARP(t nftFailer, f arpFrame) string {
	t.Helper()
	if tb.family != "arp" {
		t.Fatalf("table %s is %q, not arp", tb.name, tb.family)
	}
	var base *nftChain
	for _, c := range tb.chains {
		if c.hook == "input" {
			if base != nil {
				t.Fatalf("table %s: more than one input chain", tb.name)
			}
			base = c
		}
	}
	if base == nil {
		t.Fatalf("table %s: no input base chain", tb.name)
	}
	number := func(v string) int {
		if named, ok := map[string]int{"ip": 0x0800, "request": 1, "reply": 2}[v]; ok {
			return named
		}
		n, e := strconv.ParseInt(v, 0, 32)
		if e != nil {
			t.Fatalf("%s: unparsable value %q", base.name, v)
		}
		return int(n)
	}
	for _, rule := range base.rules {
		verdict := ""
		matched := true
		for i := 0; i < len(rule) && matched && verdict == ""; {
			switch rule[i] {
			case "iifname":
				matched = f.iif == strings.Trim(rule[i+1], `"`)
				i += 2
			case "ether":
				if rule[i+1] != "saddr" || rule[i+2] != "!=" {
					t.Fatalf("%s: unsupported ether match %v", base.name, rule)
				}
				matched = f.src != rule[i+3]
				i += 4
			case "arp":
				field := rule[i+1]
				j := i + 2
				if field == "saddr" {
					field += " " + rule[j]
					j++
				}
				negate := rule[j] == "!="
				if negate {
					j++
				}
				value := rule[j]
				var eq bool
				switch field {
				case "htype":
					eq = f.htype == number(value)
				case "ptype":
					eq = f.ptype == number(value)
				case "hlen":
					eq = f.hlen == number(value)
				case "plen":
					eq = f.plen == number(value)
				case "operation":
					for _, v := range strings.Split(strings.Trim(value, "{}"), ",") {
						eq = eq || f.op == number(v)
					}
				case "saddr ether":
					eq = f.sha == value
				case "saddr ip":
					a, e := netip.ParseAddr(value)
					if e != nil {
						t.Fatalf("%s: unparsable address %q", base.name, value)
					}
					eq = f.spa == a
				default:
					t.Fatalf("%s: interpreter does not understand arp %q in %v", base.name, field, rule)
				}
				matched = eq != negate
				i = j + 1
			case "counter":
				i++
				if i+1 < len(rule) && rule[i] == "name" {
					i += 2
				}
			case "accept", "drop":
				if i != len(rule)-1 {
					t.Fatalf("%s: verdict before end of rule %v", base.name, rule)
				}
				verdict = rule[i]
				i++
			default:
				t.Fatalf("%s: interpreter does not understand %q in %v", base.name, rule[i], rule)
			}
		}
		if matched && verdict != "" {
			return verdict
		}
	}
	if base.policy != "accept" && base.policy != "drop" {
		t.Fatalf("base chain %s has policy %q", base.name, base.policy)
	}
	return base.policy
}

var nftTableStart = regexp.MustCompile(`(?m)^table [a-z]+ `)

// splitNftTables splits one nft -f input into its table blocks.
func splitNftTables(t *testing.T, text string) []string {
	t.Helper()
	starts := nftTableStart.FindAllStringIndex(text, -1)
	if len(starts) == 0 || starts[0][0] != 0 {
		t.Fatalf("input does not start with a table: %q", text[:min(len(text), 80)])
	}
	out := []string{}
	for i, s := range starts {
		end := len(text)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		out = append(out, text[s[0]:end])
	}
	return out
}

type arpTopology struct {
	slot  int
	a     poolAddresses
	guard nftTable
}

// arpTopologies parses the ARP guard exactly as setup installs it: the second
// table of the smoke and of every slot's namespace ruleset.
func arpTopologies(t *testing.T) []arpTopology {
	t.Helper()
	out := []arpTopology{}
	for _, g := range allTopologies(t) {
		text := guestNamespacePolicy(networkPolicy("acsm_smoke", "tap0", g.inner, false, testGuestLimits), "acsm_smoke", "tap0", "10.250.0.2", "06:00:0a:fa:00:02")
		if g.slot != 0 {
			text = poolNamespacePolicy(fmt.Sprintf("acpn_%010d", g.slot), g.inner, g.a, testGuestLimits)
		}
		tables := splitNftTables(t, text)
		if len(tables) != 2 {
			t.Fatalf("slot %d: namespace ruleset has %d tables", g.slot, len(tables))
		}
		out = append(out, arpTopology{slot: g.slot, a: g.a, guard: parseNftTable(t, tables[1])})
	}
	return out
}

// Only the guest's own Ethernet/IPv4 ARP is processed. Each hostile frame
// differs from a legitimate one in exactly one field, so every rule of the
// guard is needed on its own.
func TestHostileGuestARPGuardEveryProfileAndSlot(t *testing.T) {
	topologies := arpTopologies(t)
	for _, g := range topologies {
		// Requests, replies and gratuitous ARP (the guard does not filter on
		// the target address) from the guest's own address and MAC.
		for _, op := range []int{1, 2} {
			if got := g.guard.evalARP(t, guestARP(g.a, op)); got != "accept" {
				t.Fatalf("slot %d: legitimate ARP op %d refused (%s)", g.slot, op, got)
			}
		}
		hostile := map[string]arpFrame{}
		for _, src := range []string{g.a.Gateway, g.a.PeerIP, g.a.HostIP, "0.0.0.0", "255.255.255.255", "169.254.169.254", "93.184.216.34", "10.252.0.250", "10.250.0.1"} {
			if src == g.a.GuestIP {
				continue
			}
			f := guestARP(g.a, 2)
			f.spa = netip.MustParseAddr(src)
			hostile["sender-ip-"+src] = f
		}
		macs := []string{"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "06:00:0a:fa:00:03", "06:00:0a:fa:00:02"}
		for _, other := range topologies[1:] {
			if other.slot == g.slot {
				continue
			}
			f := guestARP(g.a, 1)
			f.spa = netip.MustParseAddr(other.a.GuestIP)
			hostile["sender-ip-tenant-"+strconv.Itoa(other.slot)] = f
			macs = append(macs, other.a.MAC)
		}
		for _, mac := range macs {
			if mac == g.a.MAC {
				continue
			}
			f := guestARP(g.a, 2)
			f.sha = mac
			hostile["sender-mac-"+mac] = f
			f = guestARP(g.a, 1)
			f.src = mac
			hostile["frame-source-"+mac] = f
		}
		for _, op := range []int{0, 3, 4, 8, 9, 10} {
			f := guestARP(g.a, 1)
			f.op = op
			hostile["operation-"+strconv.Itoa(op)] = f
		}
		for _, c := range []struct {
			name  string
			patch func(*arpFrame)
		}{
			{"htype-ieee802", func(f *arpFrame) { f.htype = 6 }},
			{"htype-0", func(f *arpFrame) { f.htype = 0 }},
			{"ptype-ipv6", func(f *arpFrame) { f.ptype = 0x86dd }},
			{"ptype-arp", func(f *arpFrame) { f.ptype = 0x0806 }},
			{"hlen-8", func(f *arpFrame) { f.hlen = 8 }},
			{"hlen-0", func(f *arpFrame) { f.hlen = 0 }},
			{"plen-16", func(f *arpFrame) { f.plen = 16 }},
			{"plen-0", func(f *arpFrame) { f.plen = 0 }},
		} {
			f := guestARP(g.a, 1)
			c.patch(&f)
			hostile[c.name] = f
		}
		for label, f := range hostile {
			if got := g.guard.evalARP(t, f); got != "drop" {
				t.Fatalf("slot %d: hostile ARP %s admitted: %+v", g.slot, label, f)
			}
		}
		// The guard binds the TAP only: the host's ARP on the transit veth
		// (sender the host transit address) is untouched.
		host := arpFrame{iif: "aci0000000001", src: "02:00:00:00:00:01", htype: 1, ptype: 0x0800, hlen: 6, plen: 4, op: 2, sha: "02:00:00:00:00:01", spa: netip.MustParseAddr(g.a.HostIP)}
		if got := g.guard.evalARP(t, host); got != "accept" {
			t.Fatalf("slot %d: guard refuses host ARP on the transit veth (%s)", g.slot, got)
		}
	}
}

// The namespace ruleset is one nft transaction of exactly two tables with the
// same name: the inet policy as before and its ARP guard. The host ruleset
// carries no ARP table (guest ARP never reaches the host namespace).
func TestGuestNamespacePolicyStructureEveryProfileAndSlot(t *testing.T) {
	declared := regexp.MustCompile(`(?m)^\s*counter ([a-z0-9_]+) \{ \}`)
	check := func(label, text, inet, table, ip, mac string) {
		t.Helper()
		tables := splitNftTables(t, text)
		if len(tables) != 2 || tables[0] != inet || tables[1] != guestARPPolicy(table, "tap0", ip, mac) {
			t.Fatalf("%s: namespace ruleset is not the inet table followed by its ARP guard", label)
		}
		guard := parseNftTable(t, tables[1])
		if guard.family != "arp" || guard.name != table || len(guard.chains) != 1 {
			t.Fatalf("%s: ARP guard table %s/%s with %d chains", label, guard.family, guard.name, len(guard.chains))
		}
		c := guard.chains["arp_guard"]
		if c == nil || c.hook != "input" || c.priority != 0 || c.policy != "accept" || len(c.rules) != 8 {
			t.Fatalf("%s: ARP guard chain misplaced: %+v", label, c)
		}
		for _, rule := range c.rules {
			joined := strings.Join(rule, " ")
			if rule[0] != "iifname" || rule[1] != `"tap0"` || rule[len(rule)-1] != "drop" || !regexp.MustCompile(`counter name arp_(spoof|malformed)_drops drop$`).MatchString(joined) {
				t.Fatalf("%s: ARP guard rule not a counted TAP drop: %s", label, joined)
			}
		}
		names := []string{}
		for _, m := range declared.FindAllStringSubmatch(tables[1], -1) {
			names = append(names, m[1])
		}
		if strings.Join(names, ",") != "arp_spoof_drops,arp_malformed_drops" {
			t.Fatalf("%s: ARP guard counters %v", label, names)
		}
		if !strings.Contains(tables[1], "arp saddr ip != "+ip+" ") || !strings.Contains(tables[1], "arp saddr ether != "+mac+" ") || !strings.Contains(tables[1], `"tap0" ether saddr != `+mac+" ") {
			t.Fatalf("%s: ARP guard not bound to %s/%s", label, ip, mac)
		}
	}
	check("smoke", guestNamespacePolicy(networkPolicy("acsm_smoke", "tap0", "acismoke0001", false, testGuestLimits), "acsm_smoke", "tap0", "10.250.0.2", "06:00:0a:fa:00:02"), networkPolicy("acsm_smoke", "tap0", "acismoke0001", false, testGuestLimits), "acsm_smoke", "10.250.0.2", "06:00:0a:fa:00:02")
	for slot := 1; slot <= persistentNetworkSlots; slot++ {
		a := persistentPoolAddresses(slot)
		table := fmt.Sprintf("acpn_%010d", slot)
		check("slot"+strconv.Itoa(slot), poolNamespacePolicy(table, "aci0000000001", a, testGuestLimits), poolPolicy(table, "tap0", "aci0000000001", false, a, testGuestLimits), table, a.GuestIP, a.MAC)
		if host := poolPolicy(table, "aco0000000001", "eth0", true, a, testGuestLimits); strings.Contains(host, "table arp") || len(splitNftTables(t, host)) != 1 {
			t.Fatalf("slot %d: host ruleset is not one inet table", slot)
		}
	}
}

// Whole datagrams pass; anything still fragmented after defragmentation, and
// any IPv4 header with options, is refused on every allowed path.
func TestHostileGuestFragmentsAndOptionsRefused(t *testing.T) {
	topologies := allTopologies(t)
	host := hostTables(topologies)
	public := netip.MustParseAddr("93.184.216.34")
	for _, g := range topologies {
		tables := hostView{tables: []nftTable{g.host}, routes: map[netip.Addr]string{}}
		if g.slot != 0 {
			tables = host
		}
		own := netip.MustParseAddr(g.a.GuestIP)
		allowed := []nftPacket{
			{family: 4, mac: g.a.MAC, src: own, dst: netip.MustParseAddr("1.1.1.1"), proto: "udp", dport: 53, state: "new"},
			{family: 4, mac: g.a.MAC, src: own, dst: netip.MustParseAddr("1.1.1.1"), proto: "tcp", dport: 53, state: "new"},
			{family: 4, mac: g.a.MAC, src: own, dst: public, proto: "tcp", dport: 80, state: "new"},
			{family: 4, mac: g.a.MAC, src: own, dst: public, proto: "tcp", dport: 443, state: "new"},
		}
		for _, base := range allowed {
			for _, whole := range []uint16{0, 0x4000} { // a reassembled datagram, DF set or not
				p := base
				p.fragOff = whole
				if !guestEgress(t, g, tables, p) {
					t.Fatalf("slot %d: whole datagram refused: %+v", g.slot, p)
				}
			}
			for _, frag := range []uint16{0x2000, 0x6000, 0x00b9, 0x20b9, 0x0001, 0x1fff} {
				p := base
				p.fragOff = frag
				if guestEgress(t, g, tables, p) {
					t.Fatalf("slot %d: unreassembled fragment %#04x admitted: %+v", g.slot, frag, p)
				}
			}
			for _, ihl := range []int{6, 7, 15} {
				p := base
				p.ihl = ihl
				if guestEgress(t, g, tables, p) {
					t.Fatalf("slot %d: IPv4 options (ihl %d) admitted: %+v", g.slot, ihl, p)
				}
			}
		}
	}
}

// Each guard (VM namespace and host) refuses fragments and options on its
// own, so a weakened namespace guard is still a failure.
func TestHostileGuestFragmentGuardIndependentlyRefuses(t *testing.T) {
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
			for _, whole := range []uint16{0, 0x4000} {
				q := p
				q.fragOff = whole
				if got := side.table.evalChain(t, "ingress_guard", q, 0); got != "accept" {
					t.Fatalf("slot %d %s: guard refuses a whole datagram (%s)", g.slot, side.name, got)
				}
			}
			for _, frag := range []uint16{0x2000, 0x00b9, 0x20b9} {
				q := p
				q.fragOff = frag
				if got := side.table.evalChain(t, "ingress_guard", q, 0); got != "drop" {
					t.Fatalf("slot %d %s: guard admits fragment %#04x (%s)", g.slot, side.name, frag, got)
				}
			}
			q := p
			q.ihl = 6
			if got := side.table.evalChain(t, "ingress_guard", q, 0); got != "drop" {
				t.Fatalf("slot %d %s: guard admits IPv4 options (%s)", g.slot, side.name, got)
			}
		}
	}
}

// The fragment rule is only meaningful after reassembly: the guard must run
// after conntrack's IPv4 defragmentation (NF_IP_PRI_CONNTRACK_DEFRAG, -400)
// and before conntrack (-200), and every table must use conntrack, which is
// what registers defragmentation in its network namespace.
func TestFragmentGuardRunsAfterDefragmentation(t *testing.T) {
	for _, g := range allTopologies(t) {
		for _, tb := range []nftTable{g.namespace, g.host} {
			guard := tb.chains["ingress_guard"]
			if guard == nil || guard.hook != "prerouting" || guard.priority <= -400 || guard.priority >= -200 {
				t.Fatalf("slot %d: ingress guard does not run between defragmentation and conntrack: %+v", g.slot, guard)
			}
			conntrack := false
			for _, c := range tb.chains {
				for _, rule := range c.rules {
					for i := range rule {
						conntrack = conntrack || (rule[i] == "ct" && i+1 < len(rule) && rule[i+1] == "state")
					}
				}
			}
			if !conntrack {
				t.Fatalf("slot %d: table %s does not use conntrack, so IPv4 is not defragmented before the guard", g.slot, tb.name)
			}
			frag := false
			for _, rule := range guard.rules {
				frag = frag || strings.Contains(strings.Join(rule, " "), "ip frag-off & 0x3fff != 0 counter drop")
			}
			if !frag {
				t.Fatalf("slot %d: table %s guard has no fragment drop", g.slot, tb.name)
			}
		}
	}
}

// The ARP interpreter must refuse forms it does not model.
func TestARPInterpreterFailsClosedOnUnknownSyntax(t *testing.T) {
	text := "table arp probe {\n chain c { type filter hook input priority 0; policy accept;\n iifname \"tap0\" arp daddr ip != 10.0.0.1 drop\n }\n}\n"
	r := &nftRecorder{}
	func() {
		defer func() {
			if v := recover(); v != nil && v != r {
				panic(v)
			}
		}()
		parseNftTable(r, text).evalARP(r, guestARP(persistentPoolAddresses(1), 1))
	}()
	if !strings.Contains(r.message, `does not understand arp "daddr"`) {
		t.Fatalf("unknown arp expression was not refused: %q", r.message)
	}
}
