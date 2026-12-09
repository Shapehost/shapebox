//go:build linux

package serviceinstall

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/shapehost/shapebox/internal/hostruntime"
)

// TestForwardingExceptHeldOnTheKernel is the real-host test of the M5 r4
// w3pp-e4 held-network exemption. In a throwaway privileged network namespace
// (AGENTS_CLOUD_TEST_PRIVILEGED_NETWORK=1, root, iproute2 and nftables; the
// Mac's Colima only, one --privileged container) it prepares forwarding with
// the product's own enableForwarding and journal records, creates one
// restricted_ipv4_egress session network exactly as the product does ("ip
// netns add ac-persistent-<id>", then hostruntime's PersistentNetwork.Setup:
// the host nftables table, the veth pair with its alias and address, tap0 and
// the routes), and then runs the read-only checks against the kernel:
//
//   - the unmodified check refuses, naming the session's host link (M-C r2);
//   - the held variant (InspectHeldPersistentNetwork, then the forwarding
//     comparison without exactly that link) accepts: the kernel gave the new
//     veth exactly a copy of the default/ IPv4 settings;
//   - a wrong owner, one extra interface, one extra route through the host
//     end, one extra rule in the session's table and one extra pool table each
//     refuse;
//   - after the session's own Close (what r4's helper stop does through the
//     helper's fence), the unmodified check holds again and the held variant
//     has nothing to exempt.
//
// The checks' reads are observed to change nothing: the forwarding snapshot
// and the nftables ruleset are the same before and after each check.
func TestForwardingExceptHeldOnTheKernel(t *testing.T) {
	if os.Getenv("AGENTS_CLOUD_TEST_PRIVILEGED_NETWORK") != "1" {
		t.Skip("set AGENTS_CLOUD_TEST_PRIVILEGED_NETWORK=1 in a throwaway --privileged container (it creates network namespaces, links, routes and nftables tables)")
	}
	if os.Geteuid() != 0 {
		t.Skip("root required")
	}
	for _, b := range []string{"/usr/sbin/ip", "/usr/sbin/nft", "/usr/sbin/sysctl"} {
		if _, e := os.Stat(b); e != nil {
			t.Skipf("%s required (iproute2, nftables, procps)", b)
		}
	}
	ctx := context.Background()
	io := procForwarding{}
	run := func(args ...string) string {
		t.Helper()
		out, e := exec.CommandContext(ctx, args[0], args[1:]...).CombinedOutput()
		if e != nil {
			t.Fatalf("%v: %v: %s", args, e, out)
		}
		return string(out)
	}
	observe := func() ForwardingSnapshot {
		t.Helper()
		s, e := io.Observe(ctx)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	// A container namespace inherits the VM's forwarding; start from a boot
	// that does not forward, as lab02's did before agents-cloud-network.
	if s := observe(); s.Values["ip_forward"] == 1 {
		if e := io.Write("ip_forward", 0); e != nil {
			t.Fatal(e)
		}
	}
	before := observe()
	if before.Values["ip_forward"] != 0 {
		t.Fatal("forwarding still enabled")
	}
	if e := enableForwarding(ctx, io, before); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { restoreForwarding(ctx, io, before) })
	sha := strings.Repeat("c", 64)
	dir := preparedJournal(t, before, sha)
	if e := verifyForwardingJournal(dir, sha, observe()); e != nil {
		t.Fatalf("the prepared boot before any session: %v", e)
	}

	ws, e := os.MkdirTemp("/run", "agents-cloud-held-ws-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { os.RemoveAll(ws) })
	if e = os.Chmod(ws, 0700); e != nil {
		t.Fatal(e)
	}
	id := heldTestID
	ns := "ac-persistent-" + id
	run("/usr/sbin/ip", "netns", "add", ns)
	t.Cleanup(func() { exec.Command("/usr/sbin/ip", "netns", "delete", ns).Run() })
	n, e := hostruntime.NewPersistentNetwork(ws, id, ns)
	if e != nil {
		t.Fatal(e)
	}
	if e = n.Setup(ctx, 61001); e != nil {
		t.Fatal(e)
	}
	closed := false
	t.Cleanup(func() {
		if !closed {
			n.Close(ctx)
		}
	})
	link := hostruntime.HeldHostLink(id)
	t.Logf("session host objects:\n%s\n%s\n%s", run("/usr/sbin/ip", "-d", "link", "show", link), run("/usr/sbin/ip", "-4", "route", "show", "table", "all"), run("/usr/sbin/nft", "list", "tables"))

	ruleset := func() string { return run("/usr/sbin/nft", "-j", "list", "ruleset") }
	held := func(owner string) (hostruntime.HeldPersistentNetwork, error) {
		t.Helper()
		s0, r0 := observe(), ruleset()
		h, e := hostruntime.InspectHeldPersistentNetwork(ctx, ws, owner)
		if e == nil {
			e = verifyForwardingJournalExceptHeld(dir, sha, observe(), h, readInterfaceAlias)
		}
		if s1, r1 := observe(), ruleset(); forwardingDifference(s0, s1) != "" || r1 != r0 {
			t.Fatalf("the read-only check changed the host: %s", forwardingDifference(s0, s1))
		}
		return h, e
	}

	// The unmodified check: M-C r2's refusal, now naming the link.
	live := observe()
	if e = verifyForwardingJournal(dir, sha, live); !errors.Is(e, ErrRecoveryRequired) || !strings.Contains(e.Error(), "first at interface "+link+" (ifindex") {
		t.Fatalf("the unmodified check with a live session: %v", e)
	}
	// The kernel's copy of default/ for the new veth.
	for k, v := range live.Values {
		if s, ok := strings.CutPrefix(k, link+"/"); ok && live.Values["default/"+s] != v {
			t.Errorf("the kernel set %s=%d, default/%s=%d", k, v, s, live.Values["default/"+s])
		}
	}
	h, e := held(id)
	if e != nil {
		t.Fatalf("the exact session network: %v", e)
	}
	if h.HostLink != link || h.HostIfIndex != live.Interfaces[link] || h.Namespace != ns || h.HostTable != hostruntime.HeldHostTable(id) || h.Slot < 1 {
		t.Fatalf("held network %+v", h)
	}
	t.Logf("held network: %+v", h)

	refuse := func(name, want string, owner string) {
		t.Helper()
		if _, e := held(owner); e == nil || !strings.Contains(e.Error(), want) {
			t.Errorf("%s: %v (want %q)", name, e, want)
		}
	}
	refuse("a wrong owner", "", strings.Repeat("e", 32))

	run("/usr/sbin/ip", "link", "add", "acxheld9", "type", "dummy")
	refuse("one extra interface", "first at interface acxheld9", id)
	run("/usr/sbin/ip", "link", "del", "acxheld9")

	run("/usr/sbin/ip", "route", "add", "192.0.2.0/24", "dev", link)
	refuse("one extra route through the host end", "route 192.0.2.0/24", id)
	run("/usr/sbin/ip", "route", "del", "192.0.2.0/24", "dev", link)

	// Codex P2 on #802: a gateway-free route into the transit /30 that is not
	// the kernel's connected, local or broadcast route (here the peer's /32).
	hostAddr := netip.MustParsePrefix(h.HostAddress)
	peer := hostAddr.Addr().Next().String() + "/32"
	run("/usr/sbin/ip", "route", "add", peer, "dev", link)
	refuse("an extra transit /32 route through the host end", "route "+strings.TrimSuffix(peer, "/32"), id)
	run("/usr/sbin/ip", "route", "del", peer, "dev", link)
	run("/usr/sbin/ip", "route", "add", hostAddr.Masked().String(), "dev", link, "table", "100")
	refuse("the transit route in another table", `table "100"`, id)
	run("/usr/sbin/ip", "route", "del", hostAddr.Masked().String(), "dev", link, "table", "100")
	if _, e = held(id); e != nil {
		t.Fatalf("after removing the extra routes: %v", e)
	}

	chains := run("/usr/sbin/nft", "list", "table", "inet", h.HostTable)
	chain := ""
	for _, line := range strings.Split(chains, "\n") {
		if f := strings.Fields(line); len(f) >= 3 && f[0] == "chain" {
			chain = f[1]
			break
		}
	}
	if chain == "" {
		t.Fatalf("no chain in the session's table: %s", chains)
	}
	run("/usr/sbin/nft", "add", "rule", "inet", h.HostTable, chain, "counter", "comment", `"acx-extra"`)
	refuse("one extra rule in the session's table", "owned-host-policy", id)
	handle := ""
	for _, line := range strings.Split(run("/usr/sbin/nft", "-a", "list", "chain", "inet", h.HostTable, chain), "\n") {
		if i := strings.Index(line, "# handle "); i >= 0 && strings.Contains(line, "acx-extra") {
			handle = strings.TrimSpace(line[i+9:])
		}
	}
	if handle == "" {
		t.Fatal("the extra rule's handle not found")
	}
	run("/usr/sbin/nft", "delete", "rule", "inet", h.HostTable, chain, "handle", handle)
	if _, e = held(id); e != nil {
		t.Fatalf("after removing the extra rule: %v", e)
	}

	run("/usr/sbin/nft", "add", "table", "inet", "acpn_eeeeeeeeeeee")
	refuse("one extra pool table", "", id)
	run("/usr/sbin/nft", "delete", "table", "inet", "acpn_eeeeeeeeeeee")
	if _, e = held(id); e != nil {
		t.Fatalf("after removing the extra table: %v", e)
	}

	// The helper stop's effect: the session closes its network.
	if e = n.Close(ctx); e != nil {
		t.Fatal(e)
	}
	closed = true
	run("/usr/sbin/ip", "netns", "delete", ns)
	if e = verifyForwardingJournal(dir, sha, observe()); e != nil {
		t.Fatalf("the unmodified check after the session closed: %v", e)
	}
	refuse("no live session", "", id)
}
