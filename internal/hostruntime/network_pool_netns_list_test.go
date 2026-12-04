//go:build linux

package hostruntime

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// iproute2 (6.1.0 on lab02) prints 0 bytes for "ip -j netns list" when the
// host has no named network namespace. That is the empty list; any other
// non-array output still fails closed.
func TestPoolNetnsListObservation(t *testing.T) {
	id := strings.Repeat("a", 32)
	target := "ac-persistent-" + id
	for _, c := range []struct {
		name, out string
		present   bool
		err       error
	}{
		{"empty", "", false, nil},
		{"newline", "\n", false, nil},
		{"whitespace", " \t\r\n ", false, nil},
		{"empty-array", "[]", false, nil},
		{"empty-array-newline", "[]\n", false, nil},
		{"other-namespace", `[{"name":"ac-persistent-` + strings.Repeat("b", 32) + `","id":0}]` + "\n", false, nil},
		{"target", `[{"name":"ac-persistent-` + strings.Repeat("b", 32) + `"},{"name":"` + target + `","id":1}]`, true, nil},
		{"target-only", "[{\"name\":\"" + target + "\"}]\n", true, nil},
		{"garbage", "garbage", false, ErrRecoveryRequired},
		{"plain-text-listing", target + " (id: 0)\n", false, ErrRecoveryRequired},
		{"truncated", `[{"name":"` + target, false, ErrRecoveryRequired},
		{"object", `{"name":"` + target + `"}`, false, ErrRecoveryRequired},
		{"null", "null", false, ErrRecoveryRequired},
		{"wrong-type", `[{"name":1}]`, false, ErrRecoveryRequired},
		{"nul-byte", "\x00", false, ErrRecoveryRequired},
	} {
		t.Run(c.name, func(t *testing.T) {
			n, e := NewPersistentNetwork(privatePoolWorkspace(t), id, target)
			if e != nil {
				t.Fatal(e)
			}
			calls := 0
			n.net.executor = func(_ context.Context, input, binary string, args ...string) ([]byte, error) {
				calls++
				if input != "" || binary != "/usr/sbin/ip" || strings.Join(args, " ") != "-j netns list" {
					t.Fatalf("unexpected command %s %v", binary, args)
				}
				return []byte(c.out), nil
			}
			present, e := n.namespacePresent(context.Background())
			if calls != 1 || present != c.present || !errors.Is(e, c.err) || (c.err == nil) != (e == nil) {
				t.Fatalf("%q: present=%v err=%v calls=%d, want present=%v err=%v", c.out, present, e, calls, c.present, c.err)
			}
		})
	}
}

// A failed "ip netns list" command is never read as an empty list.
func TestPoolNetnsListCommandFailureFailsClosed(t *testing.T) {
	id := strings.Repeat("a", 32)
	n, e := NewPersistentNetwork(privatePoolWorkspace(t), id, "ac-persistent-"+id)
	if e != nil {
		t.Fatal(e)
	}
	failed := errors.New("ip failed")
	n.net.executor = func(context.Context, string, string, ...string) ([]byte, error) { return nil, failed }
	if present, e := n.namespacePresent(context.Background()); present || !errors.Is(e, failed) {
		t.Fatal("failed listing accepted", present, e)
	}
}

// VerifyGone on a host whose only named namespace was the verified one: after
// its removal the listing is 0 bytes and absence is proven, not refused.
func TestPoolVerifyGoneWithNoNamedNamespace(t *testing.T) {
	k := newPoolKernel()
	id := strings.Repeat("a", 32)
	n := poolFixture(t, k, privatePoolWorkspace(t), id)
	delete(k.links, n.claim.Namespace)
	delete(k.tables, n.claim.Namespace)
	if raw, e := k.run(context.Background(), "", "/usr/sbin/ip", "-j", "netns", "list"); e != nil || len(raw) != 0 {
		t.Fatalf("fake ip must print nothing without a namespace: %q %v", raw, e)
	}
	if e := n.VerifyGone(context.Background()); e != nil {
		t.Fatal("absence on a namespace-free host refused:", e)
	}
	// The same host with a residue is still refused: only the listing changed.
	k.tables[""][poolKernelKey("inet", n.net.table)] = "residue"
	if e := n.VerifyGone(context.Background()); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("residue accepted on a namespace-free host:", e)
	}
	delete(k.tables[""], poolKernelKey("inet", n.net.table))
	// Malformed listings keep failing closed.
	for _, out := range []string{"garbage", "null", "{}"} {
		n.net.executor = func(ctx context.Context, input, binary string, args ...string) ([]byte, error) {
			if binary == "/usr/sbin/ip" && strings.Join(args, " ") == "-j netns list" {
				return []byte(out), nil
			}
			return k.run(ctx, input, binary, args...)
		}
		if e := n.VerifyGone(context.Background()); !errors.Is(e, ErrRecoveryRequired) {
			t.Fatalf("malformed listing %q accepted: %v", out, e)
		}
	}
	// The target still present (other namespaces gone) is examined, not skipped.
	k.addNamespace(n.claim.Namespace)
	k.links[n.claim.Namespace]["tap0"] = poolLink{Name: "tap0", Index: 7}
	n.net.executor = k.run
	if e := n.VerifyGone(context.Background()); !errors.Is(e, ErrRecoveryRequired) {
		t.Fatal("tap residue in the listed namespace accepted:", e)
	}
}
