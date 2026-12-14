//go:build linux

package hostruntime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/runtimeprofile"
)

// SEC-59 tests: every deny probe must prove its own drop, a stray drop in its
// window no longer satisfies it, the probe table is inert, private to the
// deny phase and recognised only in its exact shape, and the claim's policy
// is unchanged.

func smokeProbeFixture(t *testing.T) (*smokeNetwork, *probeHost) {
	t.Helper()
	n := newSmokeNetwork("0123456789abcdef0123456789abcdef", "ac-smoke-test")
	h := newProbeHostTable(t, n.table)
	n.executor, n.probeExec = h.run, h.exec
	return n, h
}

// The stray-drop modes of one deny probe. In "leak" the probe's own packet
// got past the chain that must drop it (a policy hole) towards a silent
// destination, and a stray packet raised the probe's named counter in its
// window: exactly the SEC-59 masking case. In "stray" the probe's own packet
// never reached the dropping chain and only a stray raised the counter.
func strayDeny(h *probeHost, id, mode string) func() error {
	return func() error {
		for _, name := range denyCounter[id] {
			h.ns[name]++
		}
		if mode == "leak" {
			h.probe[denyProbeCounter(id, "before")]++
			h.probe[denyProbeCounter(id, "after")]++
		}
		return commandFailure(1, false)
	}
}

func TestPersistentProbeStrayDropNeverSatisfiesDenyProbe(t *testing.T) {
	for id := range denyCounter {
		for _, mode := range []string{"leak", "stray"} {
			n, h := probeFixture(t, optedInLane())
			h.guest[id] = []func() error{strayDeny(h, id, mode)}
			ctx, _ := probeCtx(t)
			result, e := n.Probe(ctx, "/nonexistent/vsock")
			if e == nil || result.FailedStage != id || qualificationNetworkPassed(result) || h.execs[id] != 1 {
				t.Fatal(id, mode, "a stray drop satisfied the deny probe", e, result.FailedStage)
			}
			if !strings.Contains(e.Error(), "own_flow_entered") || h.probe != nil || h.probeDeletes != 1 {
				t.Fatal(id, mode, "probe table not removed after the failure", e, h.probeDeletes)
			}
		}
	}
}

func TestSmokeProbeStrayDropNeverSatisfiesDenyProbe(t *testing.T) {
	ids := 0
	for id := range denyCounter {
		if id == "inter-vm-deny" {
			continue
		}
		ids++
		for _, mode := range []string{"leak", "stray"} {
			n, h := smokeProbeFixture(t)
			h.guest[id] = []func() error{strayDeny(h, id, mode)}
			result, e := n.probe(context.Background(), "/nonexistent/vsock")
			if e == nil || result.FailedStage != id || result.Passed() || h.execs[id] != 1 {
				t.Fatal(id, mode, "a stray drop satisfied the smoke deny probe", e, result.FailedStage)
			}
			if !strings.Contains(e.Error(), "own_flow_entered") || h.probe != nil || h.probeDeletes != 1 {
				t.Fatal(id, mode, "probe table not removed after the failure", e, h.probeDeletes)
			}
		}
	}
	if ids != 7 {
		t.Fatal("smoke deny probes", ids)
	}
}

// The existing conditions still hold on their own: a probe whose own packet
// was dropped still fails if its command succeeded or its named counter did
// not rise.
func TestDenyProbeOwnFlowDoesNotReplaceNamedCounter(t *testing.T) {
	for id := range denyCounter {
		for _, mode := range []string{"uncounted", "connected"} {
			n, h := probeFixture(t, optedInLane())
			h.guest[id] = []func() error{func() error {
				h.probe[denyProbeCounter(id, "before")]++
				if mode == "connected" {
					for _, name := range denyCounter[id] {
						h.ns[name]++
					}
					return nil
				}
				return commandFailure(1, false)
			}}
			ctx, _ := probeCtx(t)
			if result, e := n.Probe(ctx, "/nonexistent/vsock"); e == nil || result.FailedStage != id {
				t.Fatal(id, mode, e)
			}
		}
	}
}

// The table exists for the deny phase only: installed after the last allow
// probe, removed after the last deny probe and before the guest network is
// restored, in a passing and a failing probe alike.
func TestPersistentProbeDenyTableLifecycle(t *testing.T) {
	n, h := probeFixture(t, optedInLane())
	ctx, _ := probeCtx(t)
	result, e := n.Probe(ctx, "/nonexistent/vsock")
	if e != nil || !qualificationNetworkPassed(result) {
		t.Fatal(e, result)
	}
	order := strings.Join(h.order, ",")
	if !strings.Contains(order, "tcp443-allow,probe-table-install,private-deny,") || !strings.HasSuffix(order, ",spoof-mac-deny,probe-table-delete,restore-network") {
		t.Fatal(order)
	}
	if h.probeInstalls != 1 || h.probeDeletes != 1 || h.probe != nil {
		t.Fatal(h.probeInstalls, h.probeDeletes)
	}
	for _, key := range []string{"shapebox_probe", "private_deny_before"} {
		for name := range result.Counters {
			if strings.Contains(name, key) {
				t.Fatal("probe counters leaked into the evidence", name)
			}
		}
	}

	// A table of that name already present is not adopted, used or removed.
	n, h = probeFixture(t, optedInLane())
	h.probe = map[string]uint64{}
	if result, e := n.Probe(ctx, "/nonexistent/vsock"); e == nil || result.FailedStage != "deny-probe-table" || h.execs["private-deny"] != 0 || h.probeDeletes != 0 || h.probe == nil {
		t.Fatal("pre-existing probe table used", e, h.probeDeletes)
	}

	// A failed removal fails the probe.
	n, h = probeFixture(t, optedInLane())
	h.failProbeDelete = true
	if result, e := n.Probe(ctx, "/nonexistent/vsock"); e == nil || result.FailedStage != "deny-probe-cleanup" || h.probe == nil {
		t.Fatal("failed removal accepted", e)
	}

	// A probe table whose counter set changed mid-phase proves nothing.
	n, h = probeFixture(t, optedInLane())
	h.guest["port-deny"] = []func() error{func() error {
		delete(h.probe, "port_deny_after")
		h.ns["other_drops"]++
		h.probe["port_deny_before"]++
		return commandFailure(1, false)
	}}
	if result, e := n.Probe(ctx, "/nonexistent/vsock"); e == nil || result.FailedStage != "port-deny" {
		t.Fatal("changed probe counters accepted", e)
	}
	n, h = probeFixture(t, optedInLane())
	h.guest["port-deny"] = []func() error{func() error {
		delete(h.probe, "port_deny_after")
		h.probe["foreign_after"] = 0
		h.ns["other_drops"]++
		h.probe["port_deny_before"]++
		return commandFailure(1, false)
	}}
	if result, e := n.Probe(ctx, "/nonexistent/vsock"); e == nil || result.FailedStage != "port-deny" {
		t.Fatal("renamed probe counter accepted", e)
	}
	n, h = probeFixture(t, optedInLane())
	h.guest["port-deny"] = []func() error{func() error {
		h.probe["foreign_after"] = 0
		h.ns["other_drops"]++
		h.probe["port_deny_before"]++
		return commandFailure(1, false)
	}}
	if result, e := n.Probe(ctx, "/nonexistent/vsock"); e == nil || result.FailedStage != "port-deny" {
		t.Fatal("extra probe counter accepted", e)
	}

	// The smoke probe follows the same lifecycle.
	s, sh := smokeProbeFixture(t)
	if result, e := s.probe(context.Background(), "/nonexistent/vsock"); e != nil || !result.Passed() {
		t.Fatal(e, result)
	}
	if order := strings.Join(sh.order, ","); !strings.Contains(order, "tcp443-allow,probe-table-install,private-deny,") || !strings.HasSuffix(order, ",spoof-mac-deny,probe-table-delete") || sh.probe != nil {
		t.Fatal(order)
	}
	s, sh = smokeProbeFixture(t)
	sh.failProbeDelete = true
	if result, e := s.probe(context.Background(), "/nonexistent/vsock"); e == nil || result.FailedStage != "deny-probe-cleanup" || sh.probe == nil {
		t.Fatal("smoke failed removal accepted", e)
	}
}

// Each flow is exactly the probe's own: the destination and port of its
// guest command, the address and MAC the guest holds at that point.
func TestDenyProbeFlowsMatchProbeCommands(t *testing.T) {
	check := func(name string, a denyProbeAddresses, args map[string][]string, want int) {
		t.Helper()
		flows := denyProbeFlows(a)
		if len(flows) != want || len(args) != want {
			t.Fatal(name, len(flows), len(args))
		}
		for _, f := range flows {
			argv := args[f.ID]
			if f.ID == "ipv6-deny" {
				if len(argv) < 2 || argv[1] != "ping6" {
					t.Fatal(name, f.ID, argv)
				}
				continue
			}
			values := map[string]any{}
			for _, m := range f.Match {
				values[m.Protocol+" "+m.Field] = m.Value
			}
			if len(argv) != 6 || argv[1] != "nc" || values["ip daddr"] != argv[4] || fmt.Sprint(values["tcp dport"]) != argv[5] || values["meta iifname"] != "tap0" {
				t.Fatal(name, f.ID, argv, values)
			}
			// The source is the address (and, for spoof-mac-deny, the MAC)
			// the guest holds when the probe runs.
			source, mac := a.GuestIP, any(nil)
			switch f.ID {
			case "spoof-ip-deny":
				source = a.SpoofIP
			case "spoof-mac-deny":
				mac = a.SpoofMAC
			}
			if values["ip saddr"] != source || values["ether saddr"] != mac {
				t.Fatal(name, f.ID, "flow source", values)
			}
		}
	}
	for _, slot := range []int{1, 7, persistentNetworkSlots} {
		n, h := probeFixture(t, optedInLane())
		n.claim.Slot = slot
		ctx, _ := probeCtx(t)
		if _, e := n.Probe(ctx, "/nonexistent/vsock"); e != nil {
			t.Fatal(e)
		}
		check(fmt.Sprint("slot ", slot), poolDenyProbeAddresses(slot), h.probeArgs, 8)
		a := persistentPoolAddresses(slot)
		d := poolDenyProbeAddresses(slot)
		if d.GuestIP != a.GuestIP || d.Gateway != a.Gateway || d.SpoofIP != persistentSpoofIP(slot) || !strings.Contains(poolSpoofMACConfiguration(a, "06:11:22:33:44:55"), "address "+d.SpoofMAC+";") || h.probeArgs["inter-vm-deny"][4] != d.OtherGuestIP {
			t.Fatal("pool addresses", slot, d)
		}
	}
	s, h := smokeProbeFixture(t)
	if _, e := s.probe(context.Background(), "/nonexistent/vsock"); e != nil {
		t.Fatal(e)
	}
	check("smoke", smokeDenyProbeAddresses, h.probeArgs, 7)
	d := smokeDenyProbeAddresses
	if !strings.Contains(smokeSpoofIPConfiguration("x"), "ip addr add "+d.SpoofIP+"/24") || !strings.Contains(smokeSpoofMACConfiguration("x"), "address "+d.SpoofMAC+";") || !strings.Contains(smokeSpoofMACConfiguration("x"), "ip addr add "+d.GuestIP+"/30") || !strings.Contains(smokeSpoofIPConfiguration("x"), "via "+d.Gateway+";") {
		t.Fatal("smoke addresses", d)
	}
}

var denyProbeRuleLine = regexp.MustCompile(`^ meta iifname "tap0"( [a-z0-9]+ [a-z]+ [0-9a-z.:]+)+ counter name [a-z0-9_]+$`)

// The table only matches and counts: no verdict, accept policies, one rule
// per probe and side, and its chains sit one priority before and after the
// claim chain that holds each probe's counted drop rule.
func TestDenyProbeTableIsInertAndBracketsClaimChains(t *testing.T) {
	claim := map[string]string{
		"prerouting": "chain ingress_guard { type filter hook prerouting priority -300;",
		"input":      "chain input_guard { type filter hook input priority -20;",
		"forward":    "chain forward_guard { type filter hook forward priority -20;",
	}
	for name, a := range map[string]denyProbeAddresses{"smoke": smokeDenyProbeAddresses, "slot 1": poolDenyProbeAddresses(1), "slot 32": poolDenyProbeAddresses(32)} {
		flows := denyProbeFlows(a)
		text := denyProbeTableText(flows)
		if !strings.HasPrefix(text, "create table inet shapebox_probe\ntable inet shapebox_probe {\n") {
			t.Fatal(name, text)
		}
		rules, chains := 0, 0
		for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n")[2:] {
			switch {
			case strings.HasPrefix(line, " counter ") && strings.HasSuffix(line, " { }"), line == " }", line == "}":
			case strings.HasPrefix(line, " chain "):
				chains++
				if !strings.HasSuffix(line, "; policy accept;") {
					t.Fatal(name, line)
				}
			case denyProbeRuleLine.MatchString(line):
				rules++
			default:
				t.Fatal(name, "unexpected line", line)
			}
		}
		if rules != 2*len(flows) || chains != 6 {
			t.Fatal(name, rules, chains)
		}
		seen := map[string]bool{}
		for _, f := range flows {
			match := fmt.Sprint(f.Match)
			if seen[match] {
				t.Fatal(name, "two probes share a flow", f.ID)
			}
			seen[match] = true
			for _, side := range []struct {
				name  string
				delta int
			}{{"before", -1}, {"after", 1}} {
				chain := fmt.Sprintf(" chain %s_%s { type filter hook %s priority %d; policy accept;\n", f.Hook, side.name, f.Hook, f.Prio+side.delta)
				if !strings.Contains(text, chain) {
					t.Fatal(name, f.ID, chain)
				}
			}
			for _, policy := range []string{smokeNamespacePolicy("acsm_0123456789", "aci0123456789", runtimeprofile.DefaultNetworkLimits()), poolNamespacePolicy("acpn_0123456789ab", "acpi0123456789", persistentPoolAddresses(3), runtimeprofile.DefaultNetworkLimits())} {
				if !strings.Contains(policy, claim[f.Hook]) || !strings.Contains(policy, fmt.Sprintf("priority %d;", f.Prio)) {
					t.Fatal(name, f.ID, "claim chain moved", f.Hook, f.Prio)
				}
			}
		}
		for id := range denyCounter {
			if id == "inter-vm-deny" && name == "smoke" {
				continue
			}
			if !seen[fmt.Sprint(flowByID(flows, id).Match)] {
				t.Fatal(name, "deny probe without a flow", id)
			}
		}
	}
}

func flowByID(flows []denyProbeFlow, id string) denyProbeFlow {
	for _, f := range flows {
		if f.ID == id {
			return f
		}
	}
	return denyProbeFlow{}
}

// claimPolicyDigest hashes every claim policy text the helper installs: the
// smoke namespace and host tables and, for every pool slot, the namespace
// (with its ARP guard) and host tables.
func claimPolicyDigest() string {
	limits := runtimeprofile.DefaultNetworkLimits()
	h := sha256.New()
	h.Write([]byte(smokeNamespacePolicy("acsm_0123456789", "aci0123456789", limits)))
	h.Write([]byte(networkPolicy("acsm_0123456789", "aco0123456789", "eth0", true, limits)))
	for slot := 1; slot <= persistentNetworkSlots; slot++ {
		a := persistentPoolAddresses(slot)
		h.Write([]byte(poolNamespacePolicy("acpn_0123456789ab", "acpi0123456789", a, limits)))
		h.Write([]byte(poolPolicy("acpn_0123456789ab", "acpo0123456789", "eth0", true, a, limits)))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// The fix adds no rule, counter or chain to any claim policy: the text, and
// so every recorded policy fingerprint, is byte-identical to the base
// (0ce9c9d1) digest below.
func TestDenyProbeLeavesClaimPolicyUnchanged(t *testing.T) {
	const base = "0220c5693b7aa2ed841004c79f7f99e7ae47b120c5cb9daec5db6d45ef930f2b"
	if got := claimPolicyDigest(); got != base {
		t.Fatal("claim policy text changed", got)
	}
	limits := runtimeprofile.DefaultNetworkLimits()
	for _, policy := range []string{smokeNamespacePolicy("t", "i", limits), poolNamespacePolicy("t", "i", persistentPoolAddresses(1), limits)} {
		if strings.Contains(policy, denyProbeTable) || strings.Contains(policy, "_before") || strings.Contains(policy, "_after") {
			t.Fatal("probe objects in the claim policy")
		}
	}
}

// denyProbeListing renders a table as nft -j lists it, with handles and
// counter values.
func denyProbeListing(t *testing.T, objects []string) []byte {
	t.Helper()
	out := []any{map[string]any{"metainfo": map[string]any{"version": "1.0.9", "json_schema_version": 1}}}
	for i, raw := range objects {
		var object map[string]map[string]any
		if e := json.Unmarshal([]byte(raw), &object); e != nil {
			t.Fatal(e)
		}
		for kind, v := range object {
			v["handle"] = i + 1
			if kind == "counter" {
				v["packets"], v["bytes"] = 3, 180
			}
		}
		out = append(out, object)
	}
	raw, e := json.Marshal(map[string]any{"nftables": out})
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

// denyProbeLookalikes are tables named like the probe table that are not
// exactly the claim's.
func denyProbeLookalikes(t *testing.T, flows []denyProbeFlow) map[string][]byte {
	t.Helper()
	exact := denyProbeTableObjects(flows)
	replace := func(old, new string) []string {
		out := append([]string{}, exact...)
		for i, o := range out {
			if strings.Contains(o, old) {
				out[i] = strings.Replace(o, old, new, 1)
				return out
			}
		}
		t.Fatal("no object holds", old)
		return nil
	}
	rule := `{"rule":{"chain":"forward_after","expr":[{"match":{"left":{"meta":{"key":"iifname"}},"op":"==","right":"tap0"}},{"drop":null}],"family":"inet","table":"shapebox_probe"}}`
	other := persistentPoolAddresses(9).GuestIP
	return map[string][]byte{
		"verdict rule":     denyProbeListing(t, append(append([]string{}, exact...), rule)),
		"drop policy":      denyProbeListing(t, replace(`"policy":"accept"`, `"policy":"drop"`)),
		"other address":    denyProbeListing(t, replace(`"right":"1.1.1.1"`, `"right":"`+other+`"`)),
		"moved chain":      denyProbeListing(t, replace(`"prio":-21`, `"prio":-19`)),
		"missing object":   denyProbeListing(t, exact[1:]),
		"missing last":     denyProbeListing(t, append(append([]string{}, exact[:len(exact)-2]...), exact[len(exact)-1])),
		"dormant table":    denyProbeListing(t, replace(`{"table":{"family":"inet","name":"shapebox_probe"}}`, `{"table":{"family":"inet","flags":"dormant","name":"shapebox_probe"}}`)),
		"extra counter":    denyProbeListing(t, append(append([]string{}, exact...), `{"counter":{"family":"inet","name":"extra","table":"shapebox_probe"}}`)),
		"swapped counter":  denyProbeListing(t, replace(`{"counter":"port_deny_after"}`, `{"counter":"port_deny_before"}`)),
		"another slot":     denyProbeListing(t, denyProbeTableObjects(denyProbeFlows(poolDenyProbeAddresses(9)))),
		"smoke shape":      denyProbeListing(t, denyProbeTableObjects(denyProbeFlows(smokeDenyProbeAddresses))),
		"empty table":      denyProbeListing(t, []string{`{"table":{"family":"inet","name":"shapebox_probe"}}`}),
		"not nft json":     []byte(`{"nftables":{}}`),
		"extra set object": denyProbeListing(t, append(append([]string{}, exact...), `{"set":{"family":"inet","name":"s","table":"shapebox_probe","type":"ipv4_addr"}}`)),
	}
}

func TestValidateDenyProbeTableAcceptsOnlyExactShape(t *testing.T) {
	flows := denyProbeFlows(poolDenyProbeAddresses(3))
	if e := validateDenyProbeTable(denyProbeListing(t, denyProbeTableObjects(flows)), flows); e != nil {
		t.Fatal(e)
	}
	for name, raw := range denyProbeLookalikes(t, flows) {
		if validateDenyProbeTable(raw, flows) == nil {
			t.Fatal("look-alike accepted:", name)
		}
	}
}

// Recovery accepts the deny-probe table only beside the claim's inet table,
// only once, only in the inet family, and only for a network namespace.
func TestRecoveryNamespaceTablesAcceptOnlyProbeLeftover(t *testing.T) {
	probe := `{"table":{"family":"inet","name":"shapebox_probe"}}`
	inet := `{"table":{"family":"inet","name":"owned"}}`
	arp := `{"table":{"family":"arp","name":"owned"}}`
	doc := func(objects ...string) []byte { return []byte(`{"nftables":[` + strings.Join(objects, ",") + `]}`) }
	for _, good := range [][]byte{doc(inet, arp, probe), doc(probe, inet), doc(`{"metainfo":{}}`, inet, probe, arp)} {
		if present, e := recoveryNamespaceTables(good, "owned", true); e != nil || !present {
			t.Fatal(string(good), present, e)
		}
	}
	if present, e := recoveryNamespaceTables(doc(inet, arp), "owned", true); e != nil || present {
		t.Fatal(present, e)
	}
	for _, bad := range [][]byte{doc(probe), doc(arp, probe), doc(inet, probe, probe), doc(inet, `{"table":{"family":"arp","name":"shapebox_probe"}}`), doc(inet, `{"table":{"family":"ip","name":"shapebox_probe"}}`), doc(inet, `{"table":{"family":"inet","name":"shapebox_probe2"}}`)} {
		if _, e := recoveryNamespaceTables(bad, "owned", true); e == nil {
			t.Fatal("accepted", string(bad))
		}
	}
	if recoveryOnlyTable(doc(inet, probe), "owned") == nil || recoveryOnlyTable(doc(probe), "") == nil {
		t.Fatal("probe table accepted where no probe runs")
	}
}

// A leftover from a crash mid-probe: recovery's namespace proof accepts it
// (draining then deletes the namespace with it), Close removes it, and
// VerifyGone refuses a namespace that still holds it. A look-alike fails
// closed everywhere and is never removed.
func TestDenyProbeLeftoverRecoveredOnlyInExactShape(t *testing.T) {
	ctx := context.Background()
	leave := func(k *poolKernel, n *PersistentNetwork, raw []byte) {
		ns := n.claim.Namespace
		k.tables[ns][denyProbeTable] = "leftover"
		if k.listings == nil {
			k.listings = map[string][]byte{}
		}
		k.listings[ns+"|"+denyProbeTable] = raw
	}
	k := newPoolKernel()
	n := setupARPGuardPool(t, k, "a")
	flows := denyProbeFlows(poolDenyProbeAddresses(n.claim.Slot))
	leave(k, n, denyProbeListing(t, denyProbeTableObjects(flows)))
	if e := n.recoveryNamespaceFirewall(ctx); e != nil {
		t.Fatal("exact leftover refused by recovery", e)
	}
	if e := n.Close(ctx); e != nil {
		t.Fatal("exact leftover not released", e)
	}
	if _, ok := k.tables[n.claim.Namespace][denyProbeTable]; ok {
		t.Fatal("leftover remains")
	}
	if e := n.VerifyGone(ctx); e != nil {
		t.Fatal(e)
	}
	// VerifyGone refuses a namespace still holding the table.
	k.tables[n.claim.Namespace][denyProbeTable] = "leftover"
	if n.VerifyGone(ctx) == nil {
		t.Fatal("namespace with a probe table verified gone")
	}

	for name, raw := range denyProbeLookalikes(t, flows) {
		k := newPoolKernel()
		n := setupARPGuardPool(t, k, "b")
		leave(k, n, raw)
		if n.recoveryNamespaceFirewall(ctx) == nil {
			t.Fatal("recovery accepted look-alike", name)
		}
		if n.Close(ctx) == nil {
			t.Fatal("close accepted look-alike", name)
		}
		ns := n.claim.Namespace
		if _, ok := k.tables[ns][denyProbeTable]; !ok {
			t.Fatal("look-alike removed", name)
		}
		if _, ok := k.tables[ns][n.net.table]; !ok {
			t.Fatal("claim table removed beside a look-alike", name)
		}
	}
}

func TestIPv6ObservationFailureOnly(t *testing.T) {
	for _, pool := range []bool{false, true} {
		for _, tc := range []struct {
			incomplete, cleanup bool
			want                IPv6Observation
		}{
			{false, false, IPv6ObservationUnverified}, {true, false, IPv6ObservationIncomplete}, {true, true, ""},
		} {
			var run func(context.Context, string) (*NetworkEvidence, error)
			var h *probeHost
			if pool {
				n, host := probeFixture(t, optedInLane())
				run, h = n.Probe, host
			} else {
				n, host := smokeProbeFixture(t)
				run, h = n.probe, host
			}
			const id = "ipv6-deny"
			h.failProbeDelete = tc.cleanup
			h.guest[id] = []func() error{func() error {
				if tc.incomplete {
					h.probe["foreign_after"] = 0
				}
				return strayDeny(h, id, "stray")()
			}}
			ctx, _ := probeCtx(t)
			n, err := run(ctx, "/nonexistent/vsock")
			wantStage := id
			if tc.cleanup {
				wantStage = "deny-probe-cleanup"
			}
			if err == nil || n.Passed() || n.IPv6Denied || n.FailedStage != wantStage || n.IPv6Observation != tc.want || h.execs[id] != 1 || n.Counters["ipv6_drops"] != 0 {
				t.Fatalf("pool %v case %+v: %v %+v", pool, tc, err, n)
			}
		}
	}
}
