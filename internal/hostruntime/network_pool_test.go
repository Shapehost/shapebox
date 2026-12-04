//go:build linux

package hostruntime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/guestprotocol"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// This executor models only owned resources, allowing allocator/replay/cleanup
// tests without changing host networking. Actual packet enforcement is live-tested.
type poolKernel struct {
	tables   map[string]map[string]string
	links    map[string]map[string]poolLink
	routes   []poolRoute
	nsRoutes map[string][]poolRoute
	peers    map[string]string
	index    int
	// legacyARP models a helper from before the SEC-06 ARP guard: its nft -f
	// transactions never carry an arp table, so only the inet table is set up.
	legacyARP bool
	// nftLog records every nft invocation as "<namespace>|<args>|<input>".
	nftLog []string
	// listings replaces the listing of one present table, keyed
	// "<namespace>|<key>" (the deny-probe table's real shape).
	listings map[string][]byte
}

func newPoolKernel() *poolKernel {
	return &poolKernel{tables: map[string]map[string]string{"": {}}, links: map[string]map[string]poolLink{"": {"eth0": {Name: "eth0", Index: 1}}}, peers: map[string]string{}, nsRoutes: map[string][]poolRoute{}, index: 10}
}
func (k *poolKernel) addNamespace(name string) {
	k.links[name] = map[string]poolLink{"lo": {Name: "lo", Index: 1}}
	k.tables[name] = map[string]string{}
}
func (k *poolKernel) run(_ context.Context, input, binary string, args ...string) ([]byte, error) {
	namespace := ""
	if binary == "/usr/sbin/ip" && len(args) >= 4 && args[0] == "netns" && args[1] == "exec" {
		namespace = args[2]
		binary = args[3]
		args = args[4:]
		if k.links[namespace] == nil {
			return nil, errors.New("namespace missing")
		}
	}
	marshal := func(v any) ([]byte, error) { return json.Marshal(v) }
	if binary == "/usr/sbin/sysctl" {
		return nil, nil
	}
	if binary == "/usr/sbin/nft" {
		k.nftLog = append(k.nftLog, namespace+"|"+strings.Join(args, " ")+"|"+input)
		if len(args) == 2 && args[0] == "-f" && k.legacyARP {
			if i := strings.Index(input, "table arp "); i >= 0 {
				input = input[:i]
			}
		}
		if len(args) == 2 && args[0] == "-f" {
			// One input is one transaction: every table block is added and
			// every "delete table" applied, or nothing changes.
			blocks, deletes, e := poolKernelTransaction(input)
			if e != nil {
				return nil, e
			}
			for _, key := range deletes {
				if _, ok := k.tables[namespace][key]; !ok {
					return nil, errors.New("No such file or directory")
				}
			}
			for _, key := range deletes {
				delete(k.tables[namespace], key)
			}
			for key, text := range blocks {
				k.tables[namespace][key] = text
			}
			return nil, nil
		}
		if len(args) == 4 && args[0] == "delete" && args[1] == "table" {
			delete(k.tables[namespace], poolKernelKey(args[2], args[3]))
			return nil, nil
		}
		if len(args) < 3 || args[0] != "-j" {
			return nil, fmt.Errorf("unexpected nft %v", args)
		}
		if len(args) == 5 && args[2] == "table" {
			key := poolKernelKey(args[3], args[4])
			if _, present := k.tables[namespace][key]; present && k.listings[namespace+"|"+key] != nil {
				return k.listings[namespace+"|"+key], nil
			}
		}
		keys := []string{}
		for key := range k.tables[namespace] {
			family, name := poolKernelTable(key)
			if len(args) < 5 || (args[3] == family && args[4] == name) {
				keys = append(keys, key)
			}
		}
		sort.Strings(keys)
		objects := []any{}
		for _, key := range keys {
			family, name := poolKernelTable(key)
			objects = append(objects, map[string]any{"table": map[string]any{"family": family, "name": name}})
			if args[2] != "tables" {
				chain, hook := "forward_guard", "forward"
				if family == "arp" {
					chain, hook = "arp_guard", "input"
				}
				objects = append(objects, map[string]any{"chain": map[string]any{"family": family, "table": name, "name": chain, "hook": hook, "policy": "accept"}}, map[string]any{"rule": map[string]any{"family": family, "table": name, "chain": chain, "expr": k.tables[namespace][key]}})
			}
		}
		return marshal(map[string]any{"nftables": objects})
	}
	if binary != "/usr/sbin/ip" {
		return nil, fmt.Errorf("unexpected binary %s", binary)
	}
	joined := strings.Join(args, " ")
	if joined == "-j netns list" {
		out := []map[string]string{}
		for name := range k.links {
			if name != "" {
				out = append(out, map[string]string{"name": name})
			}
		}
		// iproute2 prints nothing, not "[]", without a named namespace.
		if len(out) == 0 {
			return nil, nil
		}
		return marshal(out)
	}
	if joined == "-j -4 route show default" {
		if namespace != "" {
			return marshal(k.nsRoutes[namespace])
		}
		return marshal([]poolRoute{{Destination: "default", Dev: "eth0"}})
	}
	if joined == "-j -4 route show table all" {
		routes := k.routes
		if routes == nil {
			routes = []poolRoute{}
		}
		return marshal(routes)
	}
	if joined == "-j address show" || joined == "-j link show" || joined == "-j -d link show" {
		names := []string{}
		for name := range k.links[namespace] {
			names = append(names, name)
		}
		sort.Strings(names)
		out := []poolLink{}
		for _, name := range names {
			link := k.links[namespace][name]
			if joined == "-j address show" {
				link.Alias = ""
			}
			out = append(out, link)
		}
		return marshal(out)
	}
	if len(args) > 2 && args[0] == "link" && args[1] == "add" {
		outer, inner := args[2], args[len(args)-1]
		k.index++
		k.links[namespace][outer] = poolLink{Name: outer, Index: k.index}
		k.index++
		k.links[namespace][inner] = poolLink{Name: inner, Index: k.index}
		k.peers[outer] = inner
		return nil, nil
	}
	if len(args) > 2 && args[0] == "link" && args[1] == "del" {
		name := args[2]
		delete(k.links[namespace], name)
		if peer := k.peers[name]; peer != "" {
			for _, links := range k.links {
				delete(links, peer)
			}
		}
		routes := k.routes[:0]
		for _, r := range k.routes {
			if r.Dev != name {
				routes = append(routes, r)
			}
		}
		k.routes = routes
		return nil, nil
	}
	if len(args) > 3 && args[0] == "link" && args[1] == "set" {
		name := args[2]
		link := k.links[namespace][name]
		switch args[3] {
		case "up":
			link.Flags = []string{"UP"}
			k.links[namespace][name] = link
		case "down":
			link.Flags = nil
			k.links[namespace][name] = link
		case "alias":
			link.Alias = args[4]
			k.links[namespace][name] = link
		case "netns":
			delete(k.links[namespace], name)
			k.links[args[4]][name] = link
		}
		return nil, nil
	}
	if len(args) > 2 && args[0] == "tuntap" {
		k.index++
		k.links[namespace][args[2]] = poolLink{Name: args[2], Index: k.index, MAC: "06:11:22:33:44:55"}
		return nil, nil
	}
	if len(args) > 4 && args[0] == "address" && args[1] == "add" {
		prefix := netip.MustParsePrefix(args[2])
		name := args[4]
		link := k.links[namespace][name]
		raw, _ := json.Marshal(map[string]any{"family": "inet", "local": prefix.Addr().String(), "prefixlen": prefix.Bits()})
		var address struct {
			Family, Local string
			Prefix        int `json:"prefixlen"`
		}
		json.Unmarshal(raw, &address)
		link.Addresses = append(link.Addresses, address)
		k.links[namespace][name] = link
		if namespace == "" {
			k.routes = append(k.routes, poolRoute{Destination: prefix.Masked().String(), Dev: name})
		}
		return nil, nil
	}
	if len(args) > 2 && args[0] == "route" && args[1] == "add" {
		if !linkUp(k.links[namespace][args[6]]) {
			return nil, errors.New("Nexthop device is not up")
		}
		if namespace == "" {
			k.routes = append(k.routes, poolRoute{Destination: args[2], Gateway: args[4], Dev: args[6]})
		} else {
			k.nsRoutes[namespace] = append(k.nsRoutes[namespace], poolRoute{Destination: args[2], Gateway: args[4], Dev: args[6]})
		}
		return nil, nil
	}
	if len(args) == 7 && args[0] == "route" && args[1] == "del" && namespace == "" {
		kept := k.routes[:0]
		for _, r := range k.routes {
			if r.Destination != args[2] || r.Gateway != args[4] || r.Dev != args[6] {
				kept = append(kept, r)
			}
		}
		k.routes = kept
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected ip %s", joined)
}

// The fake keys inet tables by name (as tests index them) and every other
// family as family/name.
func poolKernelKey(family, name string) string {
	if family == "inet" {
		return name
	}
	return family + "/" + name
}
func poolKernelTable(key string) (family, name string) {
	if family, name, ok := strings.Cut(key, "/"); ok {
		return family, name
	}
	return "inet", key
}

var poolKernelBlock = regexp.MustCompile(`(?m)^table ([a-z]+) ([A-Za-z0-9_]+) \{`)
var poolKernelDelete = regexp.MustCompile(`^delete table ([a-z]+) ([A-Za-z0-9_]+)$`)

// poolKernelTransaction splits an nft -f input into its table blocks and
// "delete table" statements; anything else is refused like a syntax error.
func poolKernelTransaction(input string) (map[string]string, []string, error) {
	blocks := map[string]string{}
	var deletes []string
	starts := poolKernelBlock.FindAllStringSubmatchIndex(input, -1)
	head := input
	if len(starts) > 0 {
		head = input[:starts[0][0]]
	}
	for _, line := range strings.Split(head, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		m := poolKernelDelete.FindStringSubmatch(line)
		if m == nil {
			return nil, nil, errors.New("bad policy")
		}
		deletes = append(deletes, poolKernelKey(m[1], m[2]))
	}
	for i, m := range starts {
		end := len(input)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		key := poolKernelKey(input[m[2]:m[3]], input[m[4]:m[5]])
		if _, dup := blocks[key]; dup {
			return nil, nil, errors.New("bad policy")
		}
		blocks[key] = input[m[0]:end]
	}
	if len(blocks) == 0 && len(deletes) == 0 {
		return nil, nil, errors.New("bad policy")
	}
	return blocks, deletes, nil
}
func poolFixture(t *testing.T, k *poolKernel, workspace, id string) *PersistentNetwork {
	t.Helper()
	namespace := "ac-persistent-" + id
	k.addNamespace(namespace)
	n, e := NewPersistentNetwork(workspace, id, namespace)
	if e != nil {
		t.Fatal(e)
	}
	n.net.executor = k.run
	return n
}
func privatePoolWorkspace(t *testing.T) string {
	t.Helper()
	workspace := t.TempDir()
	// Testing's per-test directory may inherit a permissive creation mode. The
	// pool intentionally requires an owner-only, explicitly provisioned root.
	if e := os.Chmod(workspace, 0700); e != nil {
		t.Fatal(e)
	}
	return workspace
}

func requireForwarding(t *testing.T) {
	t.Helper()
	raw, e := os.ReadFile("/proc/sys/net/ipv4/ip_forward")
	if e != nil || strings.TrimSpace(string(raw)) != "1" {
		t.Skip("host forwarding is not provisioned; pure allocator/policy tests still run")
	}
}
func TestPersistentNetworkConcurrentAllocationAndIsolatedCleanup(t *testing.T) {
	requireForwarding(t)
	requirePoolTransactionLock(t)
	k := newPoolKernel()
	workspace := privatePoolWorkspace(t)
	a := poolFixture(t, k, workspace, strings.Repeat("a", 32))
	b := poolFixture(t, k, workspace, strings.Repeat("b", 32))
	ctx := context.Background()
	if e := a.Setup(ctx, 61001); e != nil {
		t.Fatal(e)
	}
	if e := b.Setup(ctx, 61001); e != nil {
		t.Fatal(e)
	}
	if a.Slot() == b.Slot() || a.GuestConfig().GuestIP == b.GuestConfig().GuestIP || a.GuestConfig().MAC == b.GuestConfig().MAC {
		t.Fatal("allocation collision")
	}
	before, e := b.policyDigest(ctx, false)
	if e != nil {
		t.Fatal(e)
	}
	if e := a.Close(ctx); e != nil {
		t.Fatal(e)
	}
	if e := a.VerifyGone(ctx); e != nil {
		t.Fatal(e)
	}
	after, e := b.policyDigest(ctx, false)
	if e != nil || before != after {
		t.Fatal("peer policy changed", e)
	}
	if link, e := b.hostLink(ctx, b.net.outer); e != nil || link == nil {
		t.Fatal("peer link removed", e)
	}
	c := poolFixture(t, k, workspace, strings.Repeat("c", 32))
	if e := c.Setup(ctx, 61001); e != nil {
		t.Fatal(e)
	}
	if c.Slot() != a.Slot() {
		t.Fatal("proven-clean slot not reusable")
	}
	if e := a.Close(ctx); e != nil {
		t.Fatal("old released allocation interfered with reused slot", e)
	}
	if e := b.Close(ctx); e != nil {
		t.Fatal(e)
	}
	if e := c.Close(ctx); e != nil {
		t.Fatal(e)
	}
}
func TestPersistentNetworkRejectsChangedOrUnownedForwarding(t *testing.T) {
	requireForwarding(t)
	requirePoolTransactionLock(t)
	for _, change := range []string{"changed-policy", "foreign-forwarding", "orphan-table", "unknown-route"} {
		t.Run(change, func(t *testing.T) {
			k := newPoolKernel()
			workspace := privatePoolWorkspace(t)
			a := poolFixture(t, k, workspace, strings.Repeat("a", 32))
			if e := a.Setup(context.Background(), 61001); e != nil {
				t.Fatal(e)
			}
			switch change {
			case "changed-policy":
				k.tables[""][a.net.table] += "changed"
			case "foreign-forwarding":
				k.tables[""]["foreign"] = "unrelated forwarding rule"
			case "orphan-table":
				k.tables[""]["acpn_orphan"] = "orphan"
			case "unknown-route":
				k.routes = append(k.routes, poolRoute{Destination: "10.252.0.128/30", Dev: "eth0"})
			}
			b := poolFixture(t, k, workspace, strings.Repeat("b", 32))
			if e := b.Setup(context.Background(), 61001); e == nil {
				t.Fatal("unsafe concurrent preflight accepted", change)
			}
		})
	}
}
func TestPersistentNetworkUncertainClaimBlocksReuse(t *testing.T) {
	workspace := privatePoolWorkspace(t)
	owner, e := poolOwner()
	if e != nil {
		t.Fatal(e)
	}
	id := strings.Repeat("a", 32)
	claim := poolClaim{Version: 1, ID: id, Namespace: "ac-persistent-" + id, Slot: 1, Owner: owner, Uplink: "eth0", CreatedAt: time.Now().UTC()}
	if e := writePool(workspace, ".intent.json", claim); e != nil {
		t.Fatal(e)
	}
	records, e := readPool(workspace)
	if e != nil || records[id].Active || records[id].Released {
		t.Fatal(records, e)
	}
	requireForwarding(t)
	// Without root, Setup fails on the transaction lock before it reads the
	// claim, so the refusal below would pass for the wrong reason.
	requirePoolTransactionLock(t)
	k := newPoolKernel()
	n := poolFixture(t, k, workspace, strings.Repeat("b", 32))
	// The refusal must come from the unfinished claim itself: preflight's
	// owned-allocation binding rejects an entry that is neither active nor
	// staged. Any earlier error (request, transaction lock) would make this
	// pass vacuously.
	e = n.Setup(context.Background(), 61001)
	if e == nil {
		t.Fatal("unfinished claim adopted")
	}
	if !errors.Is(e, ErrRecoveryRequired) || !strings.Contains(e.Error(), "preflight owned-allocation-binding") {
		t.Fatalf("unfinished claim refused for another reason: %v", e)
	}
}
func TestPoolFingerprintBindsPolicyNotCounters(t *testing.T) {
	raw := func(packets int, verdict string) []byte {
		return []byte(fmt.Sprintf(`{"nftables":[{"table":{"family":"inet","name":"pool","handle":1}},{"counter":{"family":"inet","table":"pool","name":"drops","packets":%d,"bytes":42}},{"rule":{"family":"inet","table":"pool","chain":"forward","handle":4,"expr":[{"%s":null}]}}]}`, packets, verdict))
	}
	a, e := canonicalPoolTable(raw(1, "drop"), "pool")
	if e != nil {
		t.Fatal(e)
	}
	b, e := canonicalPoolTable(raw(99, "drop"), "pool")
	if e != nil || a != b {
		t.Fatal("mutable counters changed fingerprint", e)
	}
	c, e := canonicalPoolTable(raw(99, "accept"), "pool")
	if e != nil || a == c {
		t.Fatal("policy mutation not detected", e)
	}
}
func TestPoolPolicyRetainsIsolationForEverySlot(t *testing.T) {
	for slot := 1; slot <= persistentNetworkSlots; slot++ {
		a := persistentPoolAddresses(slot)
		for _, outer := range []bool{false, true} {
			text := poolPolicy("table", "ingress", "egress", outer, a, testGuestLimits)
			for _, required := range []string{a.GuestIP, "private_drops", "host_drops", "ip_spoof_drops", "ipv6_drops", "tcp dport { 80, 443 }", "169.254.0.0/16", "10.0.0.0/8"} {
				if !strings.Contains(text, required) {
					t.Fatal(slot, required)
				}
			}
			if !outer && !strings.Contains(text, a.MAC) {
				t.Fatal("MAC binding missing", strconv.Itoa(slot))
			}
			if strings.Contains(text, "10.250.0.2") {
				t.Fatal("smoke address leaked")
			}
		}
	}
}
func TestPoolTransactionLockWaitsAndHonorsCancellation(t *testing.T) {
	requirePoolTransactionLock(t)
	first, e := poolLock(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	blocked, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if second, e := poolLock(blocked); e == nil {
		second.Close()
		first.Close()
		t.Fatal("overlapping transaction lock")
	}
	result := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		next, e := poolLock(ctx)
		if e == nil {
			next.Close()
		}
		result <- e
	}()
	first.Close()
	if e := <-result; e != nil {
		t.Fatal("serialized cleanup lock not acquired", e)
	}
}
func TestPoolAmbiguousCreationNeverReleasesSlot(t *testing.T) {
	requireForwarding(t)
	requirePoolTransactionLock(t)
	k := newPoolKernel()
	workspace := privatePoolWorkspace(t)
	n := poolFixture(t, k, workspace, strings.Repeat("a", 32))
	n.net.executor = func(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
		raw, e := k.run(ctx, input, binary, args...)
		if e == nil && binary == "/usr/sbin/nft" && len(args) > 0 && args[0] == "-f" {
			return nil, errors.New("lost host table creation result")
		}
		return raw, e
	}
	if e := n.Setup(context.Background(), 61001); e == nil {
		t.Fatal("ambiguous creation accepted")
	}
	if e := n.Close(context.Background()); e == nil {
		t.Fatal("ambiguous table adopted for cleanup")
	}
	records, e := readPool(workspace)
	if e != nil || records[n.claim.ID].Released {
		t.Fatal("uncertain reservation released", e)
	}
	other := poolFixture(t, k, workspace, strings.Repeat("b", 32))
	if e := other.Setup(context.Background(), 61001); e == nil {
		t.Fatal("uncertain slot reused")
	}
}

func TestPersistentSpoofSourceIsAnotherSubnetHost(t *testing.T) {
	for slot := 1; slot <= persistentNetworkSlots; slot++ {
		own := persistentPoolAddresses(slot)
		spoof := netip.MustParseAddr(persistentSpoofIP(slot))
		if netip.MustParsePrefix(own.GuestSubnet).Contains(spoof) {
			t.Fatal("spoof source falls inside own subnet", slot, spoof)
		}
		peer := persistentPoolAddresses(slot%persistentNetworkSlots + 1)
		if spoof.String() != peer.GuestIP {
			t.Fatal("spoof source is not another slot guest host", slot, spoof)
		}
		octets := spoof.As4()
		if octets[3]%4 != 2 {
			t.Fatal("spoof source is a network, gateway, or broadcast address", slot, spoof)
		}
	}
}

func TestPoolIdentityCorrelatesDetailedLinksAndAddressIndices(t *testing.T) {
	requireForwarding(t)
	requirePoolTransactionLock(t)
	for _, corruption := range []string{"missing-alias", "changed-index", "address-index"} {
		t.Run(corruption, func(t *testing.T) {
			k := newPoolKernel()
			workspace := privatePoolWorkspace(t)
			a := poolFixture(t, k, workspace, strings.Repeat("a", 32))
			if e := a.Setup(context.Background(), 61001); e != nil {
				t.Fatal(e)
			}
			b := poolFixture(t, k, workspace, strings.Repeat("b", 32))
			if corruption == "address-index" {
				b.net.executor = func(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
					raw, e := k.run(ctx, input, binary, args...)
					if e != nil {
						return raw, e
					}
					if binary == "/usr/sbin/ip" && strings.Join(args, " ") == "-j address show" {
						var links []poolLink
						if e := json.Unmarshal(raw, &links); e != nil {
							return nil, e
						}
						for i := range links {
							if links[i].Name == a.net.outer {
								links[i].Index++
							}
						}
						return json.Marshal(links)
					}
					return raw, nil
				}
			} else {
				link := k.links[""][a.net.outer]
				if corruption == "missing-alias" {
					link.Alias = ""
				} else {
					link.Index++
				}
				k.links[""][a.net.outer] = link
			}
			if e := b.Setup(context.Background(), 61001); e == nil {
				t.Fatal("uncertain interface identity accepted", corruption)
			}
		})
	}
}

func TestPoolGatewayMACRequiresUniqueOwnedUnicastTap(t *testing.T) {
	for _, sample := range []struct {
		data  string
		valid bool
	}{
		{`[{"ifname":"tap0","address":"02:11:22:33:44:55"},{"ifname":"other","address":"02:aa:bb:cc:dd:ee"}]`, true},
		{`[{"ifname":"other","address":"02:11:22:33:44:55"}]`, false},
		{`[{"ifname":"tap0","address":"ff:ff:ff:ff:ff:ff"}]`, false},
		{`[{"ifname":"tap0","address":"00:00:00:00:00:00"}]`, false},
		{`[{"ifname":"tap0","address":"02:11:22:33:44:55"},{"ifname":"tap0","address":"02:aa:bb:cc:dd:ee"}]`, false},
	} {
		mac, e := poolGatewayMAC([]byte(sample.data))
		if sample.valid {
			if e != nil || mac != "02:11:22:33:44:55" {
				t.Fatal(mac, e)
			}
		} else if e == nil {
			t.Fatal("invalid gateway accepted", sample.data)
		}
	}
}
func TestPoolSpoofMACPinsGatewayAfterFinalLinkReset(t *testing.T) {
	for slot := 1; slot <= persistentNetworkSlots; slot++ {
		a := persistentPoolAddresses(slot)
		mac := "02:11:22:33:44:55"
		pin := poolGatewayNeighbor(a, mac)
		if pin != "/bin/busybox arp -i eth0 -s "+a.Gateway+" "+mac || strings.Contains(pin, " temp") {
			t.Fatal("gateway pin is not compatible permanent BusyBox ARP", slot, pin)
		}
		spoof := poolSpoofMACConfiguration(a, mac)
		route := "/bin/busybox ip route replace default via " + a.Gateway
		if strings.LastIndex(spoof, route) < strings.LastIndex(spoof, "ip link set eth0 up") || strings.LastIndex(spoof, route) > strings.LastIndex(spoof, pin) {
			t.Fatal("default route not restored after final link reset before ARP pin", slot)
		}
		if !strings.HasSuffix(spoof, pin) || strings.LastIndex(spoof, pin) < strings.LastIndex(spoof, "ip link set eth0 up") {
			t.Fatal("spoof packet depends on ARP after link reset", slot)
		}
		restore := poolGuestConfiguration(a, mac)
		if strings.LastIndex(restore, pin) < strings.LastIndex(restore, "ip link set eth0 up") || !strings.Contains(restore, "ip link set eth0 address "+a.MAC) || strings.Contains(restore, "06:ff:ff:ff:ff:ff") {
			t.Fatal("restoration omitted assigned identity or neighbor", slot)
		}
	}
}

func TestPersistentMACProofSeparatesIPv4FromAutonomousIPv6(t *testing.T) {
	for slot := 1; slot <= persistentNetworkSlots; slot++ {
		a := persistentPoolAddresses(slot)
		policy := poolPolicy("owned", "tap0", "inner", false, a, testGuestLimits)
		rule := fmt.Sprintf(`iifname "tap0" meta nfproto ipv4 ether saddr != %s counter name mac_spoof_drops counter name mac_spoof_ipv4_drops drop`, a.MAC)
		generic := fmt.Sprintf(`iifname "tap0" ether saddr != %s counter name mac_spoof_drops drop`, a.MAC)
		if !strings.Contains(policy, "counter mac_spoof_ipv4_drops { }") || strings.Count(policy, rule) != 1 || strings.Index(policy, rule) > strings.Index(policy, generic) {
			t.Fatal("IPv4-specific MAC proof rule missing or shadowed", slot, policy)
		}
		if strings.Contains(networkPolicy("smoke", "tap0", "inner", false, testGuestLimits), "mac_spoof_ipv4_drops") {
			t.Fatal("legacy smoke policy changed")
		}
	}
}
func TestPoolProbeDiagnosticsAreBoundedAndEscapeGuestOutput(t *testing.T) {
	for _, raw := range []string{strings.Repeat("x", 5000), strings.Repeat("\x00\n", 1000), strings.Repeat("é", 2000)} {
		text := poolDiagnosticText([]byte(raw), 1024)
		if len(text) > 1024 || strings.Contains(text, "\n") {
			t.Fatal("diagnostic text unbounded or unescaped", len(text))
		}
		e := poolProbeResultError(guestprotocol.Response{Exec: &guestprotocol.ExecResult{ExitCode: 7, TimedOut: true, Stderr: []byte(raw)}})
		if e == nil || len(e.Error()) > 1200 || !strings.Contains(e.Error(), "exit=7") || !strings.Contains(e.Error(), "timed_out=true") {
			t.Fatal(e)
		}
	}
	if e := poolProbeResultError(guestprotocol.Response{Exec: &guestprotocol.ExecResult{ExitCode: 0}}); e != nil {
		t.Fatal(e)
	}
}
