//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stagedAbandonKernel is the fake kernel with "ip netns delete", which the
// staged release runs after Close (as a session's Stop does).
func stagedAbandonKernel(k *poolKernel) func(context.Context, string, string, ...string) ([]byte, error) {
	return func(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
		if binary == "/usr/sbin/ip" && len(args) == 3 && args[0] == "netns" && args[1] == "delete" {
			if k.links[args[2]] == nil {
				return nil, errors.New("Cannot remove namespace file: No such file or directory")
			}
			delete(k.links, args[2])
			delete(k.tables, args[2])
			delete(k.nsRoutes, args[2])
			return nil, nil
		}
		return k.run(ctx, input, binary, args...)
	}
}

var stagedAbandonIdentity = func() (ObjectIdentity, error) { return ObjectIdentity{Device: 1, Inode: 42}, nil }

// TestStagedAllocationAtTheCurrentCode: the characterization M-D rests on.
// A restore-staged allocation (the W5‴ I.5 transition launch's) is refused
// by the unmodified drain verifier, which network-recover runs too, and by
// the w3pp-e4 held-claim variant (it admits only an active claim); only the
// staged variant admits it, and only that one entry.
func TestStagedAllocationAtTheCurrentCode(t *testing.T) {
	n, _, _ := stagedFixture(t)
	ws, id := n.workspace, n.claim.ID
	if e := VerifyReleasedPersistentNetworkHistory(ws); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("the unmodified drain verifier accepted a staged allocation: %v", e)
	}
	if e := VerifyReleasedPersistentNetworkHistoryExcept(ws, id); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("the held (active) variant accepted a staged allocation: %v", e)
	}
	if e := VerifyReleasedPersistentNetworkHistoryExceptStaged(ws, id); e != nil {
		t.Fatalf("the staged variant refused exactly the staged allocation: %v", e)
	}
	for name, staged := range map[string]string{"another ID": strings.Repeat("e", 32), "not an ID": "x"} {
		if e := VerifyReleasedPersistentNetworkHistoryExceptStaged(ws, staged); e == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	// An allocation with its intent only (never staged) is another state.
	stagedRecord := filepath.Join(ws, "persistent-network", id+".staged.json")
	raw, e := os.ReadFile(stagedRecord)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(stagedRecord); e != nil {
		t.Fatal(e)
	}
	if e := VerifyReleasedPersistentNetworkHistoryExceptStaged(ws, id); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("an intent-only allocation was accepted as staged: %v", e)
	}
	if e = os.WriteFile(stagedRecord, raw, 0600); e != nil {
		t.Fatal(e)
	}
	// An activation intent (or an active record) is another state.
	if e := writePool(ws, ".activation-intent.json", n.claim); e != nil {
		t.Fatal(e)
	}
	if e := VerifyReleasedPersistentNetworkHistoryExceptStaged(ws, id); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("an activation intent was accepted as staged: %v", e)
	}
}

func TestStagedAllocationExceptStagedRefusesASecondUnreleasedAllocation(t *testing.T) {
	n, k, _ := stagedFixture(t)
	other := poolFixture(t, k, n.workspace, strings.Repeat("f", 32))
	if e := other.Setup(context.Background(), 61003); e != nil {
		t.Fatal(e)
	}
	if e := VerifyReleasedPersistentNetworkHistoryExceptStaged(n.workspace, n.claim.ID); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("a second, active allocation was accepted: %v", e)
	}
	if e := other.Close(context.Background()); e != nil {
		t.Fatal(e)
	}
	if e := VerifyReleasedPersistentNetworkHistoryExceptStaged(n.workspace, n.claim.ID); e != nil {
		t.Fatalf("a released second allocation refused: %v", e)
	}
}

// TestInspectStagedPersistentNetworkIsTheClosedStage: the read-only proof
// reports the allocation exactly as setup staged it, runs only read
// commands, and refuses every drift of the closed stage.
func TestInspectStagedPersistentNetworkIsTheClosedStage(t *testing.T) {
	ctx := context.Background()
	n, k, stage := stagedFixture(t)
	id := n.claim.ID
	readOnly := func(c context.Context, input, binary string, args ...string) ([]byte, error) {
		joined := strings.Join(args, " ")
		if input != "" || !strings.Contains(" "+joined+" ", " -j ") || strings.Contains(joined, " add ") || strings.Contains(joined, " del") || strings.Contains(joined, " set ") || strings.Contains(joined, "-f ") {
			t.Errorf("a non-read command ran: %s %q", binary, joined)
		}
		return k.run(c, input, binary, args...)
	}
	got, e := inspectStagedPersistentNetwork(ctx, n.workspace, id, readOnly, stagedAbandonIdentity)
	if e != nil {
		t.Fatal(e)
	}
	a := persistentPoolAddresses(n.claim.Slot)
	want := StagedPersistentNetwork{ID: id, Namespace: "ac-persistent-" + id, Slot: n.claim.Slot, Owner: n.claim.Owner, HostLink: "acpo" + id[:10], HostIfIndex: n.claim.HostIfIndex,
		HostAddress: a.HostIP + "/30", HostTable: "acpn_" + id[:12], InnerIfIndex: n.claim.InnerIfIndex, TapIfIndex: n.claim.TapIfIndex, TapMAC: n.claim.TapMAC,
		NamespaceDevice: 1, NamespaceInode: 42, HostPolicySHA256: n.claim.HostPolicySHA256, NamespacePolicySHA256: n.claim.NamespacePolicySHA256, ClaimSHA256: stage.ClaimSHA256}
	if got != want {
		t.Fatalf("staged network\n got %+v\nwant %+v", got, want)
	}
	for _, c := range []struct {
		name string
		edit func(k *poolKernel) func() (ObjectIdentity, error)
	}{
		{"the gate opened", func(k *poolKernel) func() (ObjectIdentity, error) {
			l := k.links[""][n.net.outer]
			l.Flags = []string{"UP"}
			k.links[""][n.net.outer] = l
			return stagedAbandonIdentity
		}},
		{"a guest route", func(k *poolKernel) func() (ObjectIdentity, error) {
			k.routes = append(k.routes, poolRoute{Destination: a.GuestSubnet, Gateway: a.PeerIP, Dev: n.net.outer})
			return stagedAbandonIdentity
		}},
		{"another namespace identity", func(k *poolKernel) func() (ObjectIdentity, error) {
			return func() (ObjectIdentity, error) { return ObjectIdentity{Device: 1, Inode: 43}, nil }
		}},
		{"an extra link in the namespace", func(k *poolKernel) func() (ObjectIdentity, error) {
			k.links["ac-persistent-"+id]["eth9"] = poolLink{Name: "eth9", Index: 99}
			return stagedAbandonIdentity
		}},
		{"a changed host table", func(k *poolKernel) func() (ObjectIdentity, error) {
			k.tables[""][n.net.table] += "\n# drift"
			return stagedAbandonIdentity
		}},
		{"a host alias drift", func(k *poolKernel) func() (ObjectIdentity, error) {
			l := k.links[""][n.net.outer]
			l.Alias = "agents-cloud:other"
			k.links[""][n.net.outer] = l
			return stagedAbandonIdentity
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			n, k, _ := stagedFixture(t)
			identity := c.edit(k)
			if _, e := inspectStagedPersistentNetwork(ctx, n.workspace, n.claim.ID, k.run, identity); e == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// TestReleaseStagedPersistentNetworkThenTheUnmodifiedDrain: the release
// removes every object of the staged allocation with the product's Close,
// writes its released record and deletes the namespace; then the unmodified
// drain verifier passes. A rerun only verifies. A different planned value,
// or a release that stopped half way, refuses and changes nothing.
func TestReleaseStagedPersistentNetworkThenTheUnmodifiedDrain(t *testing.T) {
	ctx := context.Background()
	n, k, _ := stagedFixture(t)
	id, ws := n.claim.ID, n.workspace
	run := stagedAbandonKernel(k)
	want, e := inspectStagedPersistentNetwork(ctx, ws, id, run, stagedAbandonIdentity)
	if e != nil {
		t.Fatal(e)
	}
	wrong := want
	wrong.HostIfIndex++
	if e := releaseStagedPersistentNetwork(ctx, ws, id, wrong, run, stagedAbandonIdentity); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("a release against another planned value: %v", e)
	}
	if _, ok := k.links["ac-persistent-"+id]; !ok || k.links[""][n.net.outer].Index == 0 {
		t.Fatal("a refused release changed the kernel")
	}
	if e := releaseStagedPersistentNetwork(ctx, ws, id, want, run, stagedAbandonIdentity); e != nil {
		t.Fatal(e)
	}
	if _, ok := k.links["ac-persistent-"+id]; ok {
		t.Fatal("namespace remains")
	}
	if _, ok := k.links[""][n.net.outer]; ok {
		t.Fatal("host end remains")
	}
	if _, ok := k.tables[""][n.net.table]; ok {
		t.Fatal("host table remains")
	}
	if e := VerifyReleasedPersistentNetworkHistory(ws); e != nil {
		t.Fatalf("the unmodified drain verifier refused after the release: %v", e)
	}
	// The staged variant needs its staged entry: after the release it refuses.
	if e := VerifyReleasedPersistentNetworkHistoryExceptStaged(ws, id); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatalf("the staged variant accepted a pool without its staged entry: %v", e)
	}
	if _, e := os.Stat(filepath.Join(ws, "persistent-network", id+".released.json")); e != nil {
		t.Fatal(e)
	}
	before := len(k.nftLog)
	if e := releaseStagedPersistentNetwork(ctx, ws, id, want, run, stagedAbandonIdentity); e != nil {
		t.Fatalf("rerun: %v", e)
	}
	for _, l := range k.nftLog[before:] {
		if !strings.Contains(l, "|-j list ") {
			t.Fatalf("a rerun changed nftables: %s", l)
		}
	}

	t.Run("an object of the allocation back after the release refuses the rerun", func(t *testing.T) {
		n, k, _ := stagedFixture(t)
		id, ws := n.claim.ID, n.workspace
		run := stagedAbandonKernel(k)
		want, e := inspectStagedPersistentNetwork(ctx, ws, id, run, stagedAbandonIdentity)
		if e != nil {
			t.Fatal(e)
		}
		if e = releaseStagedPersistentNetwork(ctx, ws, id, want, run, stagedAbandonIdentity); e != nil {
			t.Fatal(e)
		}
		k.tables[""][n.net.table] = "table inet " + n.net.table
		if e := releaseStagedPersistentNetwork(ctx, ws, id, want, run, stagedAbandonIdentity); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatalf("a rerun accepted the allocation's host table back: %v", e)
		}
	})
	t.Run("a namespace left by an interrupted first run", func(t *testing.T) {
		n, k, _ := stagedFixture(t)
		id, ws := n.claim.ID, n.workspace
		want, e := inspectStagedPersistentNetwork(ctx, ws, id, k.run, stagedAbandonIdentity)
		if e != nil {
			t.Fatal(e)
		}
		// Close ran (released record written), the namespace deletion did not.
		failing := func(c context.Context, input, binary string, args ...string) ([]byte, error) {
			if len(args) == 3 && args[0] == "netns" && args[1] == "delete" {
				return nil, errors.New("interrupted")
			}
			return k.run(c, input, binary, args...)
		}
		if e := releaseStagedPersistentNetwork(ctx, ws, id, want, failing, stagedAbandonIdentity); e == nil {
			t.Fatal("an interrupted deletion passed")
		}
		if e := releaseStagedPersistentNetwork(ctx, ws, id, want, stagedAbandonKernel(k), stagedAbandonIdentity); e != nil {
			t.Fatalf("resume: %v", e)
		}
		if _, ok := k.links["ac-persistent-"+id]; ok {
			t.Fatal("namespace remains after the resume")
		}
	})
	t.Run("a link left in the namespace at the resumed deletion refuses", func(t *testing.T) {
		n, k, _ := stagedFixture(t)
		id, ws := n.claim.ID, n.workspace
		want, e := inspectStagedPersistentNetwork(ctx, ws, id, k.run, stagedAbandonIdentity)
		if e != nil {
			t.Fatal(e)
		}
		failing := func(c context.Context, input, binary string, args ...string) ([]byte, error) {
			if len(args) == 3 && args[0] == "netns" && args[1] == "delete" {
				return nil, errors.New("interrupted")
			}
			return k.run(c, input, binary, args...)
		}
		_ = releaseStagedPersistentNetwork(ctx, ws, id, want, failing, stagedAbandonIdentity)
		k.links["ac-persistent-"+id]["eth9"] = poolLink{Name: "eth9", Index: 99}
		if e := releaseStagedPersistentNetwork(ctx, ws, id, want, stagedAbandonKernel(k), stagedAbandonIdentity); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatalf("a namespace holding another link was deleted: %v", e)
		}
		if _, ok := k.links["ac-persistent-"+id]; !ok {
			t.Fatal("the namespace was deleted")
		}
	})
	t.Run("a released record of another claim refuses", func(t *testing.T) {
		n, k, _ := stagedFixture(t)
		id, ws := n.claim.ID, n.workspace
		run := stagedAbandonKernel(k)
		want, e := inspectStagedPersistentNetwork(ctx, ws, id, run, stagedAbandonIdentity)
		if e != nil {
			t.Fatal(e)
		}
		if e = releaseStagedPersistentNetwork(ctx, ws, id, want, run, stagedAbandonIdentity); e != nil {
			t.Fatal(e)
		}
		other := want
		other.ClaimSHA256 = strings.Repeat("0", 64)
		if e := releaseStagedPersistentNetwork(ctx, ws, id, other, run, stagedAbandonIdentity); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatalf("a rerun against another planned claim passed: %v", e)
		}
	})
	t.Run("an opened gate refuses the release", func(t *testing.T) {
		n, k, _ := stagedFixture(t)
		id, ws := n.claim.ID, n.workspace
		want, e := inspectStagedPersistentNetwork(ctx, ws, id, k.run, stagedAbandonIdentity)
		if e != nil {
			t.Fatal(e)
		}
		l := k.links[""][n.net.outer]
		l.Flags = []string{"UP"}
		k.links[""][n.net.outer] = l
		if e := releaseStagedPersistentNetwork(ctx, ws, id, want, stagedAbandonKernel(k), stagedAbandonIdentity); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatalf("an opened gate was released: %v", e)
		}
		if _, ok := k.links[""][n.net.outer]; !ok {
			t.Fatal("the host end was deleted")
		}
	})
	t.Run("a release that stopped half way refuses", func(t *testing.T) {
		n, k, _ := stagedFixture(t)
		id, ws := n.claim.ID, n.workspace
		want, e := inspectStagedPersistentNetwork(ctx, ws, id, k.run, stagedAbandonIdentity)
		if e != nil {
			t.Fatal(e)
		}
		delete(k.links[""], n.net.outer)
		if e := releaseStagedPersistentNetwork(ctx, ws, id, want, stagedAbandonKernel(k), stagedAbandonIdentity); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatalf("a partial state was released: %v", e)
		}
		if e := VerifyReleasedPersistentNetworkHistory(ws); e == nil {
			t.Fatal("a released record was written over a partial state")
		}
	})
	t.Run("a foreign namespace identity at deletion refuses", func(t *testing.T) {
		n, k, _ := stagedFixture(t)
		id, ws := n.claim.ID, n.workspace
		want, e := inspectStagedPersistentNetwork(ctx, ws, id, k.run, stagedAbandonIdentity)
		if e != nil {
			t.Fatal(e)
		}
		failing := func(c context.Context, input, binary string, args ...string) ([]byte, error) {
			if len(args) == 3 && args[0] == "netns" && args[1] == "delete" {
				return nil, errors.New("interrupted")
			}
			return k.run(c, input, binary, args...)
		}
		_ = releaseStagedPersistentNetwork(ctx, ws, id, want, failing, stagedAbandonIdentity)
		other := func() (ObjectIdentity, error) { return ObjectIdentity{Device: 1, Inode: 77}, nil }
		if e := releaseStagedPersistentNetwork(ctx, ws, id, want, stagedAbandonKernel(k), other); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatalf("a replaced namespace was deleted: %v", e)
		}
		if _, ok := k.links["ac-persistent-"+id]; !ok {
			t.Fatal("the replaced namespace was deleted")
		}
	})
}
