//go:build linux

package hostruntime

import (
	"context"
	"strings"
	"testing"
)

// TestInspectHeldPersistentNetworkIsExactlyTheSetup: the held-network proof
// (the M5 r4 w3pp-e4 plan's) accepts exactly one live allocation's host
// objects as setup created them, reports them, and refuses any other
// allocation, any extra or missing route through the host end, another pool
// table or link, a changed host table, alias or address, and a released or
// foreign claim. It runs only read commands.
func TestInspectHeldPersistentNetworkIsExactlyTheSetup(t *testing.T) {
	requireForwarding(t)
	requirePoolTransactionLock(t)
	ctx := context.Background()
	id := strings.Repeat("a", 32)
	setup := func(t *testing.T) (*poolKernel, string, *PersistentNetwork) {
		t.Helper()
		k := newPoolKernel()
		ws := privatePoolWorkspace(t)
		n := poolFixture(t, k, ws, id)
		if e := n.Setup(ctx, 61001); e != nil {
			t.Fatal(e)
		}
		return k, ws, n
	}
	k, ws, n := setup(t)
	before := len(k.nftLog)
	h, e := inspectHeldPersistentNetwork(ctx, ws, id, func(c context.Context, input, binary string, args ...string) ([]byte, error) {
		joined := binary + " " + strings.Join(args, " ")
		if input != "" || !(strings.Contains(joined, " -j ") || strings.HasPrefix(strings.Join(args, " "), "-j ")) || strings.Contains(joined, " add ") || strings.Contains(joined, " del") || strings.Contains(joined, " set ") || strings.Contains(joined, " -f ") {
			t.Errorf("a non-read command ran: %q (input %q)", joined, input)
		}
		return k.run(c, input, binary, args...)
	})
	if e != nil {
		t.Fatal(e)
	}
	a := persistentPoolAddresses(n.claim.Slot)
	want := HeldPersistentNetwork{ID: id, Namespace: "ac-persistent-" + id, Slot: n.claim.Slot, HostLink: "acpo" + id[:10], HostIfIndex: n.claim.HostIfIndex, HostAddress: a.HostIP + "/30",
		HostTable: "acpn_" + id[:12], HostPolicySHA256: n.claim.HostPolicySHA256, NamespacePolicySHA256: n.claim.NamespacePolicySHA256, GuestRoute: a.GuestSubnet + " via " + a.PeerIP}
	if h != want || h.HostLink != HeldHostLink(id) || h.HostTable != HeldHostTable(id) {
		t.Fatalf("held network %+v, want %+v", h, want)
	}
	for _, l := range k.nftLog[before:] {
		if !strings.Contains(l, "|-j list ") {
			t.Fatalf("a non-list nft command ran: %s", l)
		}
	}

	for _, c := range []struct {
		name string
		edit func(k *poolKernel, ws string, n *PersistentNetwork) string // returns the held ID to inspect
	}{
		{"an extra route through the host end", func(k *poolKernel, _ string, n *PersistentNetwork) string {
			k.routes = append(k.routes, poolRoute{Destination: "192.0.2.0/24", Dev: n.net.outer})
			return id
		}},
		{"an extra pool-range route elsewhere", func(k *poolKernel, _ string, n *PersistentNetwork) string {
			k.routes = append(k.routes, poolRoute{Destination: "10.252.0.100/30", Dev: "eth0"})
			return id
		}},
		{"the guest route missing", func(k *poolKernel, _ string, n *PersistentNetwork) string {
			kept := k.routes[:0]
			for _, r := range k.routes {
				if r.Gateway == "" {
					kept = append(kept, r)
				}
			}
			k.routes = kept
			return id
		}},
		{"the guest route twice", func(k *poolKernel, _ string, n *PersistentNetwork) string {
			for _, r := range k.routes {
				if r.Gateway != "" {
					k.routes = append(k.routes, r)
					break
				}
			}
			return id
		}},
		{"another pool table", func(k *poolKernel, _ string, _ *PersistentNetwork) string {
			k.tables[""]["acpn_bbbbbbbbbbbb"] = "x"
			return id
		}},
		{"the host table changed", func(k *poolKernel, _ string, n *PersistentNetwork) string {
			k.tables[""][n.net.table] += " extra"
			return id
		}},
		{"the namespace table changed", func(k *poolKernel, _ string, n *PersistentNetwork) string {
			k.tables[n.claim.Namespace][n.net.table] += " extra"
			return id
		}},
		{"another pool link", func(k *poolKernel, _ string, _ *PersistentNetwork) string {
			k.links[""]["acpobbbbbbbbbb"] = poolLink{Name: "acpobbbbbbbbbb", Index: 99}
			return id
		}},
		{"the host end's alias", func(k *poolKernel, _ string, n *PersistentNetwork) string {
			l := k.links[""][n.net.outer]
			l.Alias = "agents-cloud:" + strings.Repeat("b", 32)
			k.links[""][n.net.outer] = l
			return id
		}},
		{"the host end recreated", func(k *poolKernel, _ string, n *PersistentNetwork) string {
			l := k.links[""][n.net.outer]
			l.Index += 100
			k.links[""][n.net.outer] = l
			return id
		}},
		{"a foreign held claim", func(*poolKernel, string, *PersistentNetwork) string { return strings.Repeat("b", 32) }},
		{"an invalid held claim", func(*poolKernel, string, *PersistentNetwork) string { return "../" + strings.Repeat("a", 29) }},
		{"a second live allocation", func(k *poolKernel, ws string, _ *PersistentNetwork) string {
			b := poolFixture(t, k, ws, strings.Repeat("b", 32))
			if e := b.Setup(ctx, 61001); e != nil {
				t.Fatal(e)
			}
			return id
		}},
		{"the allocation released", func(_ *poolKernel, _ string, n *PersistentNetwork) string {
			if e := n.Close(ctx); e != nil {
				t.Fatal(e)
			}
			return id
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			k, ws, n := setup(t)
			held := c.edit(k, ws, n)
			if h, e := inspectHeldPersistentNetwork(ctx, ws, held, k.run); e == nil {
				t.Fatalf("accepted: %+v", h)
			}
		})
	}
	// A qualification lane's allocation of the same ID is not a session's.
	t.Run("a qualification allocation", func(t *testing.T) {
		k := newPoolKernel()
		ws := privatePoolWorkspace(t)
		ns := "ac-qualification-" + id
		k.addNamespace(ns)
		q, e := NewPersistentNetwork(ws, id, ns)
		if e != nil {
			t.Fatal(e)
		}
		q.net.executor = k.run
		if e = q.Setup(ctx, 61001); e != nil {
			t.Fatal(e)
		}
		if h, e := inspectHeldPersistentNetwork(ctx, ws, id, k.run); e == nil || !strings.Contains(e.Error(), "not a complete active claim") {
			t.Fatalf("accepted: %+v (%v)", h, e)
		}
	})
}
