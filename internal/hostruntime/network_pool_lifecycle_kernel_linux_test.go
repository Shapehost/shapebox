//go:build linux

package hostruntime

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/runtimeprofile"
	"golang.org/x/sys/unix"
)

// This opt-in test installs the production allocation in a private kernel
// namespace inside a disposable, offline VM. It never attaches a guest to
// either TAP. Packet enforcement still requires separate lab evidence.
func TestPersistentNetworkKernelLifecycle(t *testing.T) {
	const opt = "SHAPEBOX_TEST_POOL_LIFECYCLE"
	mode := os.Getenv(opt)
	if mode == "" {
		t.Skip("requires a disposable offline network test VM")
	}
	product, err := os.ReadFile("/sys/class/dmi/id/product_name")
	if err != nil || strings.TrimSpace(string(product)) != "shapebox-s15-disposable" || os.Geteuid() != 0 {
		t.Fatal("requires root on a dedicated S15 VM")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Name != "lo" {
		t.Fatal("the test VM must have only loopback")
	}
	for _, path := range []string{
		"/etc/shapebox-services", "/opt/shapebox-services", "/var/lib/shapebox-node", "/etc/shapebox-input",
		"/run/shapebox-helper-network.lock", "/etc/systemd/system/shapebox-helper.service",
		"/etc/systemd/system/shapebox-node.service", "/usr/lib/systemd/system/shapebox-helper.service",
		"/usr/lib/systemd/system/shapebox-node.service",
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatal("refusing an existing or unreadable installation path", path)
		}
	}
	if mode == "disposable-vm" {
		bin, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 75*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/usr/bin/unshare", "--net", "--mount", "--propagation", "private", "--",
			bin, "-test.run=^"+t.Name()+"$", "-test.v", "-test.count=1", "-test.timeout=65s")
		cmd.Env = []string{opt + "=child", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "TMPDIR=/run", "HOME=/root", "LANG=C"}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()+" ") {
			t.Fatalf("isolated child: %v\n%s", err, out)
		}
		return
	}
	if mode != "child" {
		t.Fatal("unknown pool test mode")
	}
	// Check both boundaries before the first mutation. A direct invocation
	// of the child cannot write the guest's network or mount over its /run.
	for _, ns := range []string{"mnt", "net"} {
		self, err := os.Stat("/proc/self/ns/" + ns)
		if err != nil {
			t.Fatal(err)
		}
		for _, pid := range []int{1, os.Getppid()} {
			other, err := os.Stat(fmt.Sprintf("/proc/%d/ns/%s", pid, ns))
			if err != nil || os.SameFile(self, other) {
				t.Fatal("requires a fresh namespace", ns)
			}
		}
	}
	if err := unix.Mount("tmpfs", "/run", "tmpfs", unix.MS_NODEV|unix.MS_NOSUID|unix.MS_NOEXEC, "mode=0700,size=16m"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir("/run/netns", 0700); err != nil {
		t.Fatal(err)
	}
	exerciseKernelPool(t)
}

func exerciseKernelPool(t *testing.T) {
	ctx := t.Context()
	run := func(tool string, args ...string) string {
		t.Helper()
		out, err := networkCommand(ctx, "", "/usr/sbin/"+tool, args...)
		if err != nil {
			t.Fatal(tool, args, err)
		}
		return string(out)
	}
	inventory := func() [4]string {
		return [4]string{
			run("ip", "-j", "link", "show"), run("ip", "-j", "-4", "route", "show", "table", "all"),
			run("ip", "-j", "netns", "list"), run("nft", "-j", "list", "ruleset"),
		}
	}
	before := inventory()
	// Setup requires forwarding and one default route. A dummy link has
	// no peer and cannot deliver anything outside this child namespace.
	run("sysctl", "-q", "-w", "net.ipv4.ip_forward=1")
	run("ip", "link", "add", "s15sink", "type", "dummy")
	run("ip", "link", "set", "s15sink", "up")
	run("ip", "route", "add", "default", "dev", "s15sink")
	workspace := privatePoolWorkspace(t)
	allocate := func(prefix string) *PersistentNetwork {
		t.Helper()
		id := strings.Repeat(prefix, 32)
		n, err := NewPersistentNetwork(workspace, id, "ac-persistent-"+id)
		if err != nil {
			t.Fatal(err)
		}
		run("ip", "netns", "add", n.claim.Namespace)
		if err := n.Setup(ctx, 61001); err != nil {
			t.Fatal("allocate", prefix, err)
		}
		return n
	}
	release := func(n *PersistentNetwork) {
		t.Helper()
		if err := n.Close(ctx); err != nil {
			t.Fatal("close", err)
		}
		if err := n.VerifyGone(ctx); err != nil {
			t.Fatal("kernel residue", err)
		}
		run("ip", "netns", "del", n.claim.Namespace)
	}
	a, b := allocate("a"), allocate("b")
	if a.Slot() == b.Slot() || a.GuestConfig().MAC == b.GuestConfig().MAC || a.GuestConfig().GuestIP == b.GuestConfig().GuestIP {
		t.Fatal("allocation collision")
	}
	observeKernelSlot(t, a)
	peer := observeKernelSlot(t, b)
	release(a)
	held, err := InspectHeldPersistentNetwork(ctx, workspace, b.claim.ID)
	if err != nil || held.HostIfIndex != b.claim.HostIfIndex || observeKernelSlot(t, b) != peer {
		t.Fatal("peer changed on release", err)
	}
	c := allocate("c")
	if c.Slot() != a.Slot() {
		t.Fatal("clean slot was not reused")
	}
	if err := a.Close(ctx); err != nil {
		t.Fatal("repeat close of released allocation", err)
	}
	observeKernelSlot(t, c)
	if observeKernelSlot(t, b) != peer {
		t.Fatal("peer changed on slot reuse")
	}
	release(c)
	again, err := InspectHeldPersistentNetwork(ctx, workspace, b.claim.ID)
	if err != nil || again != held {
		t.Fatal("peer inventory changed after slot reuse", err)
	}
	release(b)
	entries, records, err := readPoolRecords(workspace)
	if err != nil || len(entries) != 3 {
		t.Fatal("allocation history", err)
	}
	for _, n := range []*PersistentNetwork{a, b, c} {
		id := n.claim.ID
		if entries[id] != (poolEntry{Claim: n.claim, Active: true, Released: true}) ||
			!slices.Equal(records[id], []string{".active.json", ".intent.json", ".released.json"}) {
			t.Fatal("incomplete allocation history", id)
		}
	}
	run("ip", "link", "del", "s15sink")
	if inventory() != before {
		t.Fatal("links, routes, namespaces or nftables differ from the empty baseline")
	}
}

// An ordinary claim journals only the outer ifindex. Observe the inner
// and TAP identities independently while the peer is held.
type kernelSlotIdentity struct {
	inner, tap int
	mac        string
}

func observeKernelSlot(t *testing.T, n *PersistentNetwork) kernelSlotIdentity {
	t.Helper()
	ctx := t.Context()
	entries, err := readPool(n.workspace)
	if err != nil || entries[n.claim.ID] != (poolEntry{Claim: n.claim, Active: true}) || n.Limits() != runtimeprofile.DefaultNetworkLimits() {
		t.Fatal("active claim or limits", err)
	}
	// Reconcile both policy digests and each host link with the live kernel.
	if uplink, err := n.preflightInventory(ctx, entries, n.claim.Owner, false); err != nil || uplink != "s15sink" {
		t.Fatal("kernel policy inventory", err)
	}
	links, err := n.restoreLinks(ctx)
	inner, tap := links[n.net.inner], links["tap0"]
	a := persistentPoolAddresses(n.Slot())
	if err != nil || len(links) != 3 || !linkUp(inner) || !linkUp(tap) || !exactIPv4(inner, a.PeerIP) || !exactIPv4(tap, a.Gateway) ||
		tap.Index <= 0 || inner.Index <= 0 || tap.MAC == "" {
		t.Fatal("namespace links or addresses", err)
	}
	ipv6, err := n.net.ns(ctx, "", "/usr/sbin/sysctl", "-n", "net.ipv6.conf.tap0.disable_ipv6", "net.ipv6.conf."+n.net.inner+".disable_ipv6")
	if err != nil || strings.TrimSpace(string(ipv6)) != "0\n1" {
		t.Fatal("expected IPv6 enabled only on the TAP among the two links", err)
	}
	if guard, err := n.namespaceARPGuard(ctx); err != nil || !guard {
		t.Fatal("missing namespace ARP policy", err)
	}
	// Use the standard listing to preserve "ct state new". Numeric mode
	// prints a bitmask. nft also quotes the names of the counters.
	raw, err := n.net.ns(ctx, "", "/usr/sbin/nft", "list", "table", "inet", n.net.table)
	if err != nil {
		t.Fatal("list limit rules", err)
	}
	rules := strings.ReplaceAll(string(raw), `"`, "")
	for _, rule := range expectedGuestLimitRules(n.Limits()) {
		if strings.Count(rules, strings.ReplaceAll(rule, `"`, "")) != 1 {
			t.Fatalf("limit rule missing or repeated: %s\n%s", rule, raw)
		}
	}
	counters, err := n.allowProbeCounters(ctx)
	if err != nil || !allowProbeCounterKeySet(counters) {
		t.Fatal("policy counter set", err)
	}
	for name, packets := range counters {
		if packets != 0 {
			t.Fatal("unexpected traffic at", name)
		}
	}
	return kernelSlotIdentity{inner.Index, tap.Index, tap.MAC}
}
