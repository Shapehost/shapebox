//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func ins01TestPeers(t *testing.T) (*ins01Peer, *ins01Peer) {
	t.Helper()
	local, err := newINS01Peer(ins01Installed, ins01EligibleReview)
	if err != nil {
		t.Fatal("create installed peer")
	}
	t.Cleanup(local.close)
	operator, err := newINS01Peer(ins01Operator, ins01EligibleReview)
	if err != nil {
		t.Fatal("create operator peer")
	}
	t.Cleanup(operator.close)
	return local, operator
}

func TestINS01PeerTrust(t *testing.T) {
	local, op := ins01TestPeers(t)
	for _, pair := range [][2]*ins01Peer{{local, op}, {op, local}} {
		a, b := pair[0], pair[1]
		pin := ins01Digest(b.public.Root)
		r, err := a.verify(b.public, pin)
		if err != nil {
			t.Fatal("refused independent CA and endpoint pins")
		}
		for role := ins01Role(0); role < ins01RoleCount; role++ {
			if role.child() && b == local {
				if r.pins[role] != ([32]byte{}) || b.ids[role].PrivateKey != nil {
					t.Fatal("launcher held child credentials")
				}
				continue
			}
			if r.pins[role] != sha256.Sum256(b.public.Leaves[role]) {
				t.Fatal("incorrect role pin")
			}
		}
		for name, mutate := range map[string]func(*ins01Public){
			"own side":        func(p *ins01Public) { p.Side = a.public.Side },
			"same root":       func(p *ins01Public) { p.Root = a.public.Root },
			"wrong release":   func(p *ins01Public) { p.Pair = ins01Digest([]byte("other")) },
			"altered root":    func(p *ins01Public) { p.Root = p.Root[1:] },
			"missing setup":   func(p *ins01Public) { p.Leaves[ins01Setup] = nil },
			"malformed":       func(p *ins01Public) { p.Leaves[ins01Observer] = []byte("malformed") },
			"wrong endpoint":  func(p *ins01Public) { p.Leaves[ins01Witness] = p.Leaves[ins01Intent] },
			"swapped":         func(p *ins01Public) { p.Leaves[0], p.Leaves[1] = p.Leaves[1], p.Leaves[0] },
			"wrong authority": func(p *ins01Public) { p.Leaves[1] = a.public.Leaves[1] },
		} {
			bad := b.public
			mutate(&bad)
			if got, err := a.verify(bad, pin); err == nil || got != nil {
				t.Errorf("accepted %s", name)
			}
		}
		for _, bad := range []string{"", strings.Repeat("0", 64), strings.ToUpper(pin), pin[:63], ins01Digest(a.public.Root)} {
			if _, err := a.verify(b.public, bad); err == nil {
				t.Error("accepted wrong out-of-band pin")
			}
		}
	}
	peer, err := op.verify(local.public, ins01Digest(local.public.Root))
	if err != nil {
		t.Fatal("obtain issuer")
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil || local.sign(ins01Installer, pub) != nil || local.sign(ins01Installer, pub) == nil {
		t.Fatal("issuer did not consume the role")
	}
	raw := local.public.Leaves[ins01Installer]
	if peer.accept(ins01Installer, ins01Installed, raw) != nil || peer.accept(ins01Installer, ins01Installed, raw) == nil {
		t.Fatal("accepted replay or rejected original child")
	}
	if local.sign(ins01Confirmation, pub) != nil || peer.accept(ins01Confirmation, ins01Installed, local.public.Leaves[ins01Confirmation]) == nil {
		t.Fatal("same key used by two roles")
	}
}

func TestINS01PeerWire(t *testing.T) {
	var wire bytes.Buffer
	want := ins01Finished{"a"}
	var recv ins01Finished
	if ins01Send(&wire, want) != nil || ins01Receive(&wire, &recv) != nil || recv != want || wire.Len() != 0 {
		t.Fatal("frame did not round-trip")
	}
	for _, bad := range []string{"", "null", "{}", `{"Complete":"a","Complete":"a"}`, `{"Unknown":"a"}`, `{"Complete":"a"} `, strings.Repeat("A", ins01WireLimit+1)} {
		var frame bytes.Buffer
		if binary.Write(&frame, binary.BigEndian, uint32(len(bad))) != nil {
			t.Fatal("write header")
		}
		frame.WriteString(bad)
		var got ins01Finished
		if ins01Receive(&frame, &got) == nil {
			t.Fatalf("accepted noncanonical frame of %d bytes", len(bad))
		}
	}
	if ins01Send(&wire, strings.Repeat("a", ins01WireLimit+1)) == nil || wire.Len() != 0 {
		t.Fatal("sent oversized frame")
	}
}

func TestINS01PeerSetup(t *testing.T) {
	for _, bad := range []bool{false, true} {
		local, op := ins01TestPeers(t)
		c, d := net.Pipe()
		defer c.Close()
		defer d.Close()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		pin := ins01Digest(op.public.Root)
		if bad {
			pin = ins01Digest([]byte("unapproved"))
		}
		done := make(chan *ins01Link, 1)
		go func() {
			a, err := ins01SetupLink(ctx, c, local, pin)
			if err != nil {
				c.Close()
			}
			done <- a
		}()
		b, err := ins01SetupLink(ctx, d, op, ins01Digest(local.public.Root))
		a := <-done
		if bad {
			if a != nil || b != nil || err == nil {
				t.Fatal("unreviewed CA reached protected stream")
			}
			continue
		}
		if err != nil || a == nil || b == nil {
			t.Fatal("independent peer verification failed")
		}
		test := ins01Digest([]byte("stage"))
		pin = a.loginReview(test)
		if !ins01ExpectedPin(pin) || b.loginReview(test) != pin || a.loginReview("") != "" || a.loginReview(ins01EligibleCLI) == pin {
			t.Fatal("login approval does not bind both guests and evidence")
		}
		one, e1 := ins01FixturePassword(a.channel, ins01EligibleReview)
		two, e2 := ins01FixturePassword(b.channel, ins01EligibleReview)
		if e1 != nil || e2 != nil || one != two || !ins01ExpectedPin(one) {
			t.Fatal("ephemeral login binding mismatch")
		}
		if _, err := ins01FixturePassword(a.channel, ""); err == nil {
			t.Fatal("missing pair binding")
		}
		d.Close()
		c.Close()
	}
}

func TestINS01PeerSocket(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal("socketpair")
	}
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	if !ins01Unnamed(fds[0]) || !ins01Unnamed(fds[1]) || ins01Unnamed(-1) {
		t.Fatal("wrong anonymous socket classification")
	}
	if unix.Bind(fds[0], &unix.SockaddrUnix{Name: "@"}) != nil {
		t.Fatal("bind abstract test address")
	}
	if ins01Unnamed(fds[0]) || ins01Unnamed(fds[1]) {
		t.Fatal("accepted abstract name")
	}
}

func TestINS01PeerDispatch(t *testing.T) {
	for _, side := range []string{"", ins01Installed, ins01Operator, "127.0.0.1"} {
		if ins01PeerGuest(side) {
			t.Fatal("incorrect isolated host accepted")
		}
		if _, err := ins01Gate(t.Context(), side, "", true); err == nil {
			t.Fatal("accepted an empty approval")
		}
	}
	for _, invalid := range []string{"", strings.Repeat("0", 64), "not-a-pin"} {
		if _, err := newINS01Peer(ins01Installed, invalid); err == nil {
			t.Fatal("expected release review refusal")
		}
	}
	if _, err := newINS01Peer("127.0.0.1", ins01EligibleReview); err == nil {
		t.Fatal("accepted a non-fixture address")
	}
}
