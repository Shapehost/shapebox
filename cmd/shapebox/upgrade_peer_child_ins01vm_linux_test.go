//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

func ins01ChildRoles() [3]ins01Role {
	return [3]ins01Role{ins01Installer, ins01Confirmation, ins01Witness}
}

// The parent receives the three public keys only. Keep the corresponding
// signing keys with the child until the final operator connection closes.
type ins01PrivateRoles struct {
	keys [3]ed25519.PrivateKey
}

func (p *ins01PrivateRoles) close() {
	for i, k := range p.keys {
		clear(k)
		p.keys[i] = nil
	}
}
func (p *ins01PrivateRoles) create() (serviceinstall.INS01ChildKeys, error) {
	var pub serviceinstall.INS01ChildKeys
	for _, k := range p.keys {
		if k != nil {
			return pub, errINS01Peer
		}
	}
	for i := range p.keys {
		key, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			p.close()
			return serviceinstall.INS01ChildKeys{}, errINS01Peer
		}
		pub[i], p.keys[i] = key, private
	}
	return pub, nil
}

// Verify every role on both machines, including the reserved peers
// whose private keys are deliberately unavailable to the child.
func ins01CheckPeers(bundle serviceinstall.INS01ChildChannels, pair string) ([2]*ins01Remote, error) {
	var zero, all [2]*ins01Remote
	if pair != ins01EligibleReview {
		return zero, errINS01Peer
	}
	records := [2]ins01Public{ins01Public(bundle.Installed), ins01Public(bundle.Operator)}
	used := map[string]bool{}
	for i, p := range records {
		if p.Side != [2]string{ins01Installed, ins01Operator}[i] || p.Pair != pair {
			return zero, errINS01Peer
		}
		root, err := p.ca(ins01Digest(p.Root))
		if err != nil || used[string(root.RawSubjectPublicKeyInfo)] {
			return zero, errINS01Peer
		}
		used[string(root.RawSubjectPublicKeyInfo)] = true
		all[i] = &ins01Remote{root: root, keys: used}
	}
	for i, p := range records {
		for j, der := range p.Leaves {
			if all[i].accept(ins01Role(j), p.Side, der) != nil {
				return zero, errINS01Peer
			}
		}
	}
	return all, nil
}

func (l *ins01Link) issueChild(ctx context.Context, keys serviceinstall.INS01ChildKeys) (serviceinstall.INS01ChildChannels, error) {
	var zero serviceinstall.INS01ChildChannels
	if l == nil || !l.issued.CompareAndSwap(false, true) || l.local == nil || l.peer == nil || l.local.root == nil || l.peer.root == nil || ctx == nil || ctx.Err() != nil || l.local.public.Side != ins01Installed || len(l.local.key) != ed25519.PrivateKeySize {
		return zero, errINS01Peer
	}
	p := *l.local
	other := l.public
	for i, key := range keys {
		if len(key) != ed25519.PublicKeySize || [32]byte(key) == ([32]byte{}) {
			return zero, errINS01Peer
		}
		der, err := x509.MarshalPKIXPublicKey(key)
		if err != nil || l.peer.keys[string(der)] {
			return zero, errINS01Peer
		}
		for _, before := range keys[:i] {
			if bytes.Equal(key, before) {
				return zero, errINS01Peer
			}
		}
	}
	for i, role := range ins01ChildRoles() {
		if p.sign(role, keys[i]) != nil {
			return zero, errINS01Peer
		}
	}
	out := serviceinstall.INS01ChildChannels{Installed: serviceinstall.INS01PublicPeer(p.public), Operator: serviceinstall.INS01PublicPeer(other)}
	both, err := ins01CheckPeers(out, p.public.Pair)
	if err != nil || !bytes.Equal(both[0].root.Raw, l.local.root.Raw) || !bytes.Equal(both[1].root.Raw, l.peer.root.Raw) || both[1].pins != l.peer.pins || ctx.Err() != nil {
		return zero, errINS01Peer
	}
	for i, identity := range l.local.ids {
		if !ins01Role(i).child() && (len(identity.Certificate) != 1 || both[0].pins[i] != sha256.Sum256(identity.Certificate[0])) {
			return zero, errINS01Peer
		}
	}
	return out, nil
}

// Only the three previously unissued identities may arrive after setup.
// Their CA must be the one independently pinned over the serial channel.
func (l *ins01Link) childOffer(ctx context.Context, bundle serviceinstall.INS01ChildChannels) error {
	if l == nil || !l.issued.CompareAndSwap(false, true) || l.local == nil || l.peer == nil || l.local.root == nil || l.peer.root == nil || ctx == nil || ctx.Err() != nil || l.local.public.Side != ins01Operator {
		return errINS01Peer
	}
	both, err := ins01CheckPeers(bundle, l.local.public.Pair)
	if err != nil || !bytes.Equal(both[0].root.Raw, l.peer.root.Raw) || !bytes.Equal(both[1].root.Raw, l.local.root.Raw) {
		return errINS01Peer
	}
	for i, cert := range l.local.ids {
		if len(cert.Certificate) != 1 || both[1].pins[i] != sha256.Sum256(cert.Certificate[0]) {
			return errINS01Peer
		}
		if ins01Role(i).child() {
			if l.peer.pins[i] != ([32]byte{}) || l.public.Leaves[i] != nil {
				return errINS01Peer
			}
		} else if l.peer.pins[i] != both[0].pins[i] {
			return errINS01Peer
		}
	}
	return ctx.Err()
}

type ins01RoleAck struct{ SHA256 string }

func ins01RoleDigest(bundle serviceinstall.INS01ChildChannels) string {
	payload, err := json.Marshal(bundle)
	if err != nil {
		return ""
	}
	return ins01Digest(append([]byte("shapebox/ins01-child-roles/v1\x00"), payload...))
}
func (l *ins01Link) authorizeChild(ctx context.Context, keys serviceinstall.INS01ChildKeys) (serviceinstall.INS01ChildChannels, error) {
	var ack ins01RoleAck
	bundle, err := l.issueChild(ctx, keys)
	if err != nil || l.channel == nil || ins01Send(l.channel, bundle) != nil || ins01Receive(l.channel, &ack) != nil || !ins01ExpectedPin(ack.SHA256) || ack.SHA256 != ins01RoleDigest(bundle) || ctx.Err() != nil {
		return serviceinstall.INS01ChildChannels{}, errINS01Peer
	}
	return bundle, nil
}
func (l *ins01Link) receiveChild(ctx context.Context) (serviceinstall.INS01ChildChannels, error) {
	var bundle serviceinstall.INS01ChildChannels
	if l == nil || l.channel == nil || ins01Receive(l.channel, &bundle) != nil || l.childOffer(ctx, bundle) != nil {
		return serviceinstall.INS01ChildChannels{}, errINS01Peer
	}
	digest := ins01RoleDigest(bundle)
	if !ins01ExpectedPin(digest) || ins01Send(l.channel, ins01RoleAck{digest}) != nil || ctx.Err() != nil {
		return serviceinstall.INS01ChildChannels{}, errINS01Peer
	}
	return bundle, nil
}

// The child reconstructs its three local identities against the
// authenticated owner response. It has no CA signer or operator keys.
func (p *ins01PrivateRoles) identities(bundle serviceinstall.INS01ChildChannels, pair string) ([ins01RoleCount]tls.Certificate, [2]*ins01Remote, error) {
	var ids, zero [ins01RoleCount]tls.Certificate
	var none [2]*ins01Remote
	peers, err := ins01CheckPeers(bundle, pair)
	if err != nil {
		return zero, none, errINS01Peer
	}
	for i, role := range ins01ChildRoles() {
		if len(p.keys[i]) != ed25519.PrivateKeySize {
			return zero, none, errINS01Peer
		}
		cert := tls.Certificate{Certificate: [][]byte{bytes.Clone(bundle.Installed.Leaves[role])}, PrivateKey: p.keys[i]}
		c, err := upgradegrant.EndpointIdentity(cert, role.usage(ins01Installed))
		if err != nil || sha256.Sum256(c.Certificate[0]) != peers[0].pins[role] {
			return zero, none, errINS01Peer
		}
		ids[role] = c
	}
	return ids, peers, nil
}

func (p *ins01PrivateRoles) open(ctx context.Context, bundle serviceinstall.INS01ChildChannels, pair string) (serviceinstall.INS01InstallerLinks, error) {
	var zero serviceinstall.INS01InstallerLinks
	ids, peers, err := p.identities(bundle, pair)
	if err != nil || ctx == nil || ctx.Err() != nil {
		return zero, errINS01Peer
	}
	op := peers[1]
	endpoint := func(role ins01Role) serviceinstall.UpgradeEndpoint {
		return serviceinstall.UpgradeEndpoint{Address: role.address(), ServerName: role.name(), Identity: ids[role], Roots: op.roots(), Peer: op.pins[role]}
	}
	remote := func(role ins01Role) [2][32]byte {
		return [2][32]byte{op.pins[role], peers[0].pins[role]}
	}
	l, err := ins01Listen(ctx, ins01Installer)
	if err != nil {
		return zero, errINS01Peer
	}
	return serviceinstall.INS01InstallerLinks{
		Installer:    serviceinstall.UpgradeListener{Listener: l, Identity: ids[ins01Installer], Roots: op.roots(), Peer: op.pins[ins01Installer]},
		Confirmation: endpoint(ins01Confirmation), Witness: endpoint(ins01Witness),
		Publication: remote(ins01Custodian), ReadOnly: remote(ins01ReadOnly), Observation: remote(ins01Observer),
	}, nil
}
