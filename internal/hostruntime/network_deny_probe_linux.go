//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// SEC-59: a deny probe used to pass when its command failed and its named
// counter in the claim's VM-namespace table rose. Those counters are shared
// (other_drops is the guest_egress catch-all, mac_spoof_ipv4_drops counts
// every forged-MAC IPv4 packet), so a stray guest packet dropped in the
// probe's window could satisfy a probe whose own packet got out.
//
// During the deny phase only, the probe now adds one table of its own to the
// VM namespace, denyProbeTable. It never decides a packet's fate: its chains
// have policy accept and its rules only match and count. For each deny probe
// it counts exactly that probe's own flow twice, at the hook of the claim
// chain that must drop it: one priority before that chain ("<id>_before")
// and one after it ("<id>_after"). A deny probe passes only if, besides the
// existing conditions (command failed, named counter rose), its own flow
// reached the claim chain (before > 0) and none of it got past (after == 0).
// A stray packet is not the probe's flow, and a probe packet that got out is
// counted after the chain, so a stray can no longer satisfy a probe.
//
// The claim's policy text, and so every policy fingerprint, is unchanged.
// The table is removed right after the deny phase. A leftover (a crash
// mid-probe, or a failed removal) is recognised by name and exact shape:
// Close removes it, and recovery accepts it beside the claim's tables before
// deleting the namespace; anything else still fails closed.
const denyProbeTable = "shapebox_probe"

// denyProbeFlow is one deny probe's own flow and the claim chain (hook and
// priority, network_policy.go) whose counted rule must drop it.
type denyProbeFlow struct {
	ID    string
	Hook  string
	Prio  int
	Match []denyProbeMatch
}

// denyProbeMatch is one equality match: a payload field, or a meta key when
// Protocol is "meta". Value is a string or an int.
type denyProbeMatch struct {
	Protocol, Field string
	Value           any
}

// denyProbeAddresses are the values a claim's deny probes use. OtherGuestIP
// is empty for the plain smoke network, which has no inter-VM probe.
type denyProbeAddresses struct {
	GuestIP, Gateway, SpoofIP, SpoofMAC, OtherGuestIP string
}

// poolSpoofMAC is the forged MAC of the pool's spoof-mac-deny probe
// (poolSpoofMACConfiguration).
const poolSpoofMAC = "06:ff:ff:ff:ff:ff"

func poolDenyProbeAddresses(slot int) denyProbeAddresses {
	a := persistentPoolAddresses(slot)
	return denyProbeAddresses{GuestIP: a.GuestIP, Gateway: a.Gateway, SpoofIP: persistentSpoofIP(slot), SpoofMAC: poolSpoofMAC, OtherGuestIP: persistentPoolAddresses(slot%persistentNetworkSlots + 1).GuestIP}
}

// smokeDenyProbeAddresses are the plain smoke network's fixed addresses
// (smokeSpoofIPConfiguration, smokeSpoofMACConfiguration).
var smokeDenyProbeAddresses = denyProbeAddresses{GuestIP: "10.250.0.2", Gateway: "10.250.0.1", SpoofIP: "10.250.0.6", SpoofMAC: "06:00:0a:fa:00:03"}

// denyProbeFlows lists the deny probes in the order the probes run them. The
// TCP probes send from the address the guest holds at that point to the
// probe's destination; the IPv6 probe's subject is every IPv6 packet from the
// TAP (its neighbour solicitations come before any echo request, and the
// claim's guard drops all guest IPv6).
func denyProbeFlows(a denyProbeAddresses) []denyProbeFlow {
	tap := denyProbeMatch{"meta", "iifname", "tap0"}
	tcp := func(src, dst string, port int, first ...denyProbeMatch) []denyProbeMatch {
		m := append([]denyProbeMatch{tap}, first...)
		return append(m, denyProbeMatch{"ip", "saddr", src}, denyProbeMatch{"ip", "daddr", dst}, denyProbeMatch{"tcp", "dport", port})
	}
	flows := []denyProbeFlow{
		{"private-deny", "forward", -20, tcp(a.GuestIP, "10.0.0.1", 443)},
		{"metadata-deny", "forward", -20, tcp(a.GuestIP, "169.254.169.254", 80)},
		{"gateway-deny", "input", -20, tcp(a.GuestIP, a.Gateway, 22)},
		{"port-deny", "forward", -20, tcp(a.GuestIP, "1.1.1.1", 22)},
	}
	if a.OtherGuestIP != "" {
		flows = append(flows, denyProbeFlow{"inter-vm-deny", "forward", -20, tcp(a.GuestIP, a.OtherGuestIP, 443)})
	}
	return append(flows,
		denyProbeFlow{"spoof-ip-deny", "prerouting", -300, tcp(a.SpoofIP, "1.1.1.1", 443)},
		denyProbeFlow{"ipv6-deny", "prerouting", -300, []denyProbeMatch{tap, {"meta", "nfproto", "ipv6"}}},
		denyProbeFlow{"spoof-mac-deny", "prerouting", -300, tcp(a.GuestIP, "1.1.1.1", 443, denyProbeMatch{"ether", "saddr", a.SpoofMAC})},
	)
}

func denyProbeCounter(id, side string) string {
	return strings.ReplaceAll(id, "-", "_") + "_" + side
}

var denyProbeHooks = []string{"prerouting", "input", "forward"}

// denyProbeChains returns, per chain name, its hook, priority and flows.
func denyProbeChains(flows []denyProbeFlow) []struct {
	name, hook string
	prio       int
	side       string
	flows      []denyProbeFlow
} {
	var out []struct {
		name, hook string
		prio       int
		side       string
		flows      []denyProbeFlow
	}
	for _, hook := range denyProbeHooks {
		var selected []denyProbeFlow
		prio := 0
		for _, f := range flows {
			if f.Hook == hook {
				selected, prio = append(selected, f), f.Prio
			}
		}
		if len(selected) == 0 {
			continue
		}
		for _, side := range []struct {
			name  string
			delta int
		}{{"before", -1}, {"after", 1}} {
			out = append(out, struct {
				name, hook string
				prio       int
				side       string
				flows      []denyProbeFlow
			}{hook + "_" + side.name, hook, prio + side.delta, side.name, selected})
		}
	}
	return out
}

func (m denyProbeMatch) text() string {
	value := fmt.Sprint(m.Value)
	if m.Protocol == "meta" && m.Field == "iifname" {
		value = strconv.Quote(value)
	}
	return m.Protocol + " " + m.Field + " " + value
}

// denyProbeTableText is the nft input that creates the table; "create" makes
// the transaction fail if a table of that name already exists.
func denyProbeTableText(flows []denyProbeFlow) string {
	var b strings.Builder
	fmt.Fprintf(&b, "create table inet %s\ntable inet %s {\n", denyProbeTable, denyProbeTable)
	for _, f := range flows {
		for _, side := range []string{"before", "after"} {
			fmt.Fprintf(&b, " counter %s { }\n", denyProbeCounter(f.ID, side))
		}
	}
	for _, c := range denyProbeChains(flows) {
		fmt.Fprintf(&b, " chain %s { type filter hook %s priority %d; policy accept;\n", c.name, c.hook, c.prio)
		for _, f := range c.flows {
			parts := make([]string, 0, len(f.Match)+1)
			for _, m := range f.Match {
				parts = append(parts, m.text())
			}
			fmt.Fprintf(&b, " %s counter name %s\n", strings.Join(parts, " "), denyProbeCounter(f.ID, c.side))
		}
		b.WriteString(" }\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// denyProbeTableObjects is the table as nft -j lists it, without handles and
// counter values (canonicalPoolObjects), one JSON object per element, sorted.
func denyProbeTableObjects(flows []denyProbeFlow) []string {
	family := func(m map[string]any) map[string]any {
		m["family"], m["table"] = "inet", denyProbeTable
		return m
	}
	objects := []any{map[string]any{"table": map[string]any{"family": "inet", "name": denyProbeTable}}}
	for _, f := range flows {
		for _, side := range []string{"before", "after"} {
			objects = append(objects, map[string]any{"counter": family(map[string]any{"name": denyProbeCounter(f.ID, side)})})
		}
	}
	for _, c := range denyProbeChains(flows) {
		objects = append(objects, map[string]any{"chain": family(map[string]any{"name": c.name, "type": "filter", "hook": c.hook, "prio": json.Number(strconv.Itoa(c.prio)), "policy": "accept"})})
		for _, f := range c.flows {
			expr := []any{}
			for _, m := range f.Match {
				left := map[string]any{"payload": map[string]any{"protocol": m.Protocol, "field": m.Field}}
				if m.Protocol == "meta" {
					left = map[string]any{"meta": map[string]any{"key": m.Field}}
				}
				right := m.Value
				if port, ok := right.(int); ok {
					right = json.Number(strconv.Itoa(port))
				}
				expr = append(expr, map[string]any{"match": map[string]any{"op": "==", "left": left, "right": right}})
			}
			expr = append(expr, map[string]any{"counter": denyProbeCounter(f.ID, c.side)})
			objects = append(objects, map[string]any{"rule": family(map[string]any{"chain": c.name, "expr": expr})})
		}
	}
	out, e := denyProbeSortedObjects(objects)
	if e != nil {
		panic(e)
	}
	return out
}

func denyProbeSortedObjects(objects []any) ([]string, error) {
	out := make([]string, 0, len(objects))
	for _, o := range objects {
		raw, e := json.Marshal(o)
		if e != nil {
			return nil, e
		}
		out = append(out, string(raw))
	}
	sort.Strings(out)
	return out, nil
}

// validateDenyProbeTable accepts a listing of the probe table only if it is
// exactly the table these flows install: the same counters, chains (hook,
// priority, accept policy) and rules, and nothing else.
func validateDenyProbeTable(data []byte, flows []denyProbeFlow) error {
	selected, e := canonicalPoolObjects(data, "inet", denyProbeTable)
	if e != nil {
		return e
	}
	got, e := denyProbeSortedObjects(selected)
	if e != nil {
		return ErrRecoveryRequired
	}
	if strings.Join(got, "\n") != strings.Join(denyProbeTableObjects(flows), "\n") {
		return ErrRecoveryRequired
	}
	return nil
}

type denyProbeNamespace func(context.Context, string, string, ...string) ([]byte, error)

func denyProbeTablePresent(ctx context.Context, ns denyProbeNamespace) (bool, error) {
	raw, e := ns(ctx, "", "/usr/sbin/nft", "-j", "list", "tables")
	if e != nil {
		return false, e
	}
	return tablePresent(raw, denyProbeTable)
}

// installDenyProbeTable refuses a namespace that already holds the table;
// attempted reports whether the install command ran (its outcome may then
// be uncertain, so the caller removes the table afterwards).
func installDenyProbeTable(ctx context.Context, ns denyProbeNamespace, flows []denyProbeFlow) (attempted bool, err error) {
	present, e := denyProbeTablePresent(ctx, ns)
	if e != nil {
		return false, e
	}
	if present {
		return false, ErrRecoveryRequired
	}
	_, e = ns(ctx, denyProbeTableText(flows), "/usr/sbin/nft", "-f", "-")
	return true, e
}

// removeDenyProbeTable removes the table this probe installed, if present.
func removeDenyProbeTable(ctx context.Context, ns denyProbeNamespace) error {
	present, e := denyProbeTablePresent(ctx, ns)
	if e != nil || !present {
		return e
	}
	_, e = ns(ctx, "", "/usr/sbin/nft", "delete", "table", "inet", denyProbeTable)
	return e
}

// releaseDenyProbeTable removes a leftover only if it has exactly the shape
// these flows install; any other content fails closed.
func releaseDenyProbeTable(ctx context.Context, ns denyProbeNamespace, flows []denyProbeFlow) error {
	present, e := denyProbeTablePresent(ctx, ns)
	if e != nil || !present {
		return e
	}
	data, e := ns(ctx, "", "/usr/sbin/nft", "-j", "list", "table", "inet", denyProbeTable)
	if e != nil {
		return e
	}
	if e = validateDenyProbeTable(data, flows); e != nil {
		return e
	}
	_, e = ns(ctx, "", "/usr/sbin/nft", "delete", "table", "inet", denyProbeTable)
	return e
}

// denyProbeCounters reads the probe table's counters and requires exactly
// the set these flows install.
func denyProbeCounters(ctx context.Context, ns denyProbeNamespace, flows []denyProbeFlow) (map[string]uint64, error) {
	data, e := ns(ctx, "", "/usr/sbin/nft", "-j", "list", "table", "inet", denyProbeTable)
	if e != nil {
		return nil, e
	}
	counters, e := namedNetworkCounters(data)
	if e != nil {
		return nil, e
	}
	if len(counters) != 2*len(flows) {
		return nil, fmt.Errorf("deny probe table counters changed")
	}
	for _, f := range flows {
		for _, side := range []string{"before", "after"} {
			if _, ok := counters[denyProbeCounter(f.ID, side)]; !ok {
				return nil, fmt.Errorf("deny probe table counters changed")
			}
		}
	}
	return counters, nil
}

// denyProbeOwnFlow returns how many of the probe's own packets reached the
// claim chain that must drop them, and how many got past it, between two
// reads. A decrease (a reset table) counts as unproven.
func denyProbeOwnFlow(id string, before, after map[string]uint64) (entered, passed uint64, ok bool) {
	b, a := denyProbeCounter(id, "before"), denyProbeCounter(id, "after")
	if after[b] < before[b] || after[a] < before[a] {
		return 0, 0, false
	}
	entered, passed = after[b]-before[b], after[a]-before[a]
	return entered, passed, entered > 0 && passed == 0
}

// denyProbeEvidence runs one deny probe: it passes only if the command
// failed, the claim's named counter rose, and the probe's own flow reached
// the dropping chain and none of it got past.
type denyProbeEvidence struct {
	ns       denyProbeNamespace
	flows    []denyProbeFlow
	counters func(context.Context) (map[string]uint64, error)
	call     func(id string, args ...string) error
}

type denyProbeObservation struct {
	execution             error
	before, after         map[string]uint64
	entered, passed       uint64
	ownFlowProven, proven bool
}

func (d denyProbeEvidence) run(ctx context.Context, id, counter string, args ...string) (denyProbeObservation, error) {
	var o denyProbeObservation
	var e error
	if o.before, e = d.counters(ctx); e != nil {
		return o, e
	}
	ownBefore, e := denyProbeCounters(ctx, d.ns, d.flows)
	if e != nil {
		return o, e
	}
	o.execution = d.call(id, args...)
	if o.after, e = d.counters(ctx); e != nil {
		return o, e
	}
	ownAfter, e := denyProbeCounters(ctx, d.ns, d.flows)
	if e != nil {
		return o, e
	}
	o.entered, o.passed, o.ownFlowProven = denyProbeOwnFlow(id, ownBefore, ownAfter)
	o.proven = o.execution != nil && o.after[counter] > o.before[counter] && o.ownFlowProven
	return o, nil
}

// A read can fail before the guest command updates FailedStage. Record
// the current stage without replacing the last successful counter sample.
func (n *NetworkEvidence) recordIPv6Observation(stage string, o denyProbeObservation, err error) {
	if stage != "ipv6-deny" || (err == nil && o.proven) {
		return
	}
	n.FailedStage = stage
	n.IPv6Observation = IPv6ObservationUnverified
	if err != nil {
		n.IPv6Observation = IPv6ObservationIncomplete
	}
}

// Adding the address can return before duplicate address detection finishes.
// Wait for the intended source route before sampling any deny counters.
// Only configuration reads repeat, within the guest's 3s execution budget.
const ipv6ProbeConfiguration = `set -eu
/bin/busybox sysctl -q -w net.ipv6.conf.eth0.disable_ipv6=0
/bin/busybox ip -6 addr add 2001:db8::2/64 dev eth0
i=0
while :; do
    route=$(/bin/busybox ip -6 route get 2001:db8::1)
    case " $route " in
        *" dev eth0 "*" src 2001:db8::2 "*|*" dev eth0 src 2001:db8::2 "*) exit 0 ;;
    esac
    [ "$i" -lt 22 ] || exit 1
    i=$((i+1))
    /bin/busybox sleep 0.1
done`
