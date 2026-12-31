//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"bytes"
	"context"
	"testing"

	"github.com/shapehost/shapebox/internal/serviceinstall"
)

// Validate the authenticated setup again immediately before serving any
// role. The child keys are not issued until the local launcher authenticates
// the installer's direct parent, image, credentials and process identity.
func (l *ins01Link) ownerChannels(ctx context.Context, pair string) (serviceinstall.INS01OwnerLinks, error) {
	var zero serviceinstall.INS01OwnerLinks
	if l == nil || l.local == nil || l.peer == nil || l.local.root == nil || l.peer.root == nil || l.channel == nil || l.issued.Load() ||
		l.local.public.Side != ins01Installed || l.local.public.Pair != pair || l.public.Side != ins01Operator || !ins01ExpectedPin(pair) ||
		ctx == nil || ctx.Err() != nil {
		return zero, errINS01Peer
	}
	s := l.channel.ConnectionState()
	op, err := l.local.verify(l.public, ins01Digest(l.peer.root.Raw))
	if err != nil || op.pins != l.peer.pins || !s.HandshakeComplete || s.NegotiatedProtocol != "shapebox-ins01-"+ins01Setup.name()+"/v1" || len(s.PeerCertificates) != 1 ||
		!bytes.Equal(s.PeerCertificates[0].Raw, l.public.Leaves[ins01Setup]) {
		return zero, errINS01Peer
	}
	for _, r := range []ins01Role{ins01Observer, ins01Intent} {
		cert := l.local.ids[r].Certificate
		if len(cert) != 1 || !bytes.Equal(cert[0], l.local.public.Leaves[r]) || op.pins[r] == ([32]byte{}) {
			return zero, errINS01Peer
		}
	}
	return serviceinstall.INS01OwnerLinks{
		Observer: serviceinstall.UpgradeListener{Identity: l.local.ids[ins01Observer], Roots: op.roots(), Peer: op.pins[ins01Observer]},
		Intent:   serviceinstall.UpgradeEndpoint{Address: ins01Intent.address(), ServerName: ins01Intent.name(), Identity: l.local.ids[ins01Intent], Roots: op.roots(), Peer: op.pins[ins01Intent]},
		Issue:    l.authorizeChild,
	}, nil
}

func (l *ins01Link) openOwner(ctx context.Context, pair string) (serviceinstall.INS01OwnerLinks, error) {
	channels, err := l.ownerChannels(ctx, pair)
	if err != nil {
		return serviceinstall.INS01OwnerLinks{}, errINS01Peer
	}
	listener, err := ins01Listen(ctx, ins01Observer)
	if err != nil {
		return serviceinstall.INS01OwnerLinks{}, errINS01Peer
	}
	channels.Observer.Listener = listener
	return channels, nil
}

func TestINS01PeerOwnerChannels(t *testing.T) {
	ctx, owner, op := ins01ConnectedPair(t)
	pair := owner.local.public.Pair
	links, err := owner.ownerChannels(ctx, pair)
	if err != nil || links.Observer.Listener != nil || links.Issue == nil || links.Observer.Peer == links.Intent.Peer ||
		links.Intent.Address != "192.0.2.2:17508" || links.Intent.ServerName != "ins01-8.test" || links.Intent.Prepare(map[[32]byte]bool{links.Observer.Peer: true}) != nil {
		t.Fatal("owner channels")
	}
	if _, err := op.ownerChannels(ctx, pair); err == nil {
		t.Fatal("operator became supervisor")
	}
	if _, err := owner.ownerChannels(ctx, ins01Digest(nil)); err == nil {
		t.Fatal("pair mismatch")
	}
	owner.local.ids[ins01Observer], owner.local.ids[ins01Custodian] = owner.local.ids[ins01Custodian], owner.local.ids[ins01Observer]
	if _, err := owner.ownerChannels(ctx, pair); err == nil {
		t.Fatal("substituted local identity")
	}
	owner.local.ids[ins01Observer], owner.local.ids[ins01Custodian] = owner.local.ids[ins01Custodian], owner.local.ids[ins01Observer]
	owner.issued.Store(true)
	if _, err := owner.ownerChannels(ctx, pair); err == nil {
		t.Fatal("repeated provisioning")
	}
}
