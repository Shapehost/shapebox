//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

func ins01ConnectedPair(t *testing.T) (context.Context, *ins01Link, *ins01Link) {
	t.Helper()
	local, other := ins01TestPeers(t)
	c, d := net.Pipe()
	t.Cleanup(func() { c.Close(); d.Close() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	done := make(chan *ins01Link, 1)
	go func() {
		first, err := ins01SetupLink(ctx, c, local, ins01Digest(other.public.Root))
		if err != nil {
			c.Close()
		}
		done <- first
	}()
	op, err := ins01SetupLink(ctx, d, other, ins01Digest(local.public.Root))
	owner := <-done
	if err != nil || owner == nil || op == nil {
		t.Fatal("pinned setup")
	}
	return ctx, owner, op
}

func TestINS01PeerChildDistribution(t *testing.T) {
	ctx, owner, op := ins01ConnectedPair(t)
	var keys ins01PrivateRoles
	pubs, err := keys.create()
	if err != nil {
		t.Fatal("child creation")
	}
	defer keys.close()
	if _, err := keys.create(); err == nil {
		t.Fatal("replaced keys")
	}
	done := make(chan serviceinstall.INS01ChildChannels, 1)
	go func() {
		roles, err := owner.authorizeChild(ctx, pubs)
		if err != nil {
			roles = serviceinstall.INS01ChildChannels{}
		}
		done <- roles
	}()
	received, err := op.receiveChild(ctx)
	signed := <-done
	if err != nil || received.Installed.Side != ins01Installed || ins01RoleDigest(received) != ins01RoleDigest(signed) {
		t.Fatal("child publication")
	}
	ids, peers, err := keys.identities(signed, ins01EligibleReview)
	if err != nil || peers[1].pins != owner.peer.pins {
		t.Fatal("child verification")
	}
	for i, role := range ins01ChildRoles() {
		if len(ids[role].Certificate) != 1 || !bytes.Equal(ids[role].Certificate[0], signed.Installed.Leaves[role]) ||
			!bytes.Equal(ids[role].Leaf.PublicKey.(ed25519.PublicKey), pubs[i]) || owner.local.ids[role].PrivateKey != nil || owner.local.public.Leaves[role] != nil {
			t.Fatal("wrong role or signer returned to owner")
		}
	}
	if _, err := owner.issueChild(ctx, pubs); err == nil || op.childOffer(ctx, received) == nil {
		t.Fatal("repeated certificate approval")
	}
	k := keys.keys[0]
	keys.close()
	if !bytes.Equal(k, make([]byte, len(k))) {
		t.Fatal("uncleared key")
	}
	if _, _, err := keys.identities(signed, ins01EligibleReview); err == nil {
		t.Fatal("accepted retired keys")
	}
}

func TestINS01PeerChildRefuses(t *testing.T) {
	for _, mode := range []string{"parent", "peer", "duplicate", "truncated", "zero", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			ctx, owner, op := ins01ConnectedPair(t)
			var k ins01PrivateRoles
			pubs, err := k.create()
			if err != nil {
				t.Fatal("keys")
			}
			defer k.close()
			bad := pubs
			switch mode {
			case "parent":
				bad[1] = owner.local.key.Public().(ed25519.PublicKey)
			case "peer":
				bad[2] = op.local.ids[ins01Observer].PrivateKey.(ed25519.PrivateKey).Public().(ed25519.PublicKey)
			case "duplicate":
				bad[2] = bad[1]
			case "truncated":
				bad[0] = bad[0][:31]
			case "zero":
				bad[2] = make([]byte, 32)
			case "cancel":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			if _, err := owner.issueChild(ctx, bad); err == nil {
				t.Fatal("accepted invalid request")
			}
			if _, err := owner.issueChild(t.Context(), pubs); err == nil {
				t.Fatal("reused failed request")
			}
		})
	}
}

func TestINS01PeerChildBinding(t *testing.T) {
	ctx, owner, op := ins01ConnectedPair(t)
	var child, foreign ins01PrivateRoles
	pub, _ := child.create()
	defer child.close()
	if _, err := foreign.create(); err != nil {
		t.Fatal(err)
	}
	defer foreign.close()
	bundle, err := owner.issueChild(ctx, pub)
	if err != nil {
		t.Fatal("roles")
	}
	if _, _, err := foreign.identities(bundle, ins01EligibleReview); err == nil {
		t.Fatal("accepted an unrelated signer")
	}
	if _, _, err := child.identities(bundle, ins01Digest([]byte("other"))); err == nil {
		t.Fatal("unreviewed pair")
	}
	wrong := bundle
	wrong.Installed.Leaves[ins01Installer] = bundle.Installed.Leaves[ins01Observer]
	if op.childOffer(ctx, wrong) == nil || op.childOffer(ctx, bundle) == nil {
		t.Fatal("role drift or retry")
	}
	if _, _, err := child.identities(wrong, ins01EligibleReview); err == nil {
		t.Fatal("swapped installer")
	}
	wrong = bundle
	wrong.Operator.Root = bundle.Installed.Root
	if _, _, err := child.identities(wrong, ins01EligibleReview); err == nil {
		t.Fatal("shared root")
	}
}
