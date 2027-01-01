//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Only two isolated guests participate. Both independently measure the
// signed pair and exchange CA fingerprints on their supervisor channels.
const (
	ins01Installed = "192.0.2.1"
	ins01Operator  = "192.0.2.2"
)

var errINS01Peer = errors.New("unverified INS-01 peer")

type ins01Role int

const (
	ins01Setup ins01Role = iota
	ins01Dashboard
	ins01Installer
	ins01Observer
	ins01Custodian
	ins01ReadOnly
	ins01Confirmation
	ins01Witness
	ins01Intent
	ins01RoleCount
)

// Each role uses one address and two unique TLS identities. The installer
// generates its own three keys after the launcher authenticates the child.
func (r ins01Role) child() bool {
	return r == ins01Installer || r == ins01Confirmation || r == ins01Witness
}

func (r ins01Role) server() string {
	switch r {
	case ins01Confirmation, ins01Witness, ins01Intent:
		return ins01Operator
	}
	return ins01Installed
}

func (r ins01Role) address() string {
	return fmt.Sprintf("%s:%d", r.server(), 17500+int(r))
}

func (r ins01Role) name() string {
	return fmt.Sprintf("ins01-%d.test", r)
}

func (r ins01Role) usage(side string) x509.ExtKeyUsage {
	if r.server() == side {
		return x509.ExtKeyUsageServerAuth
	}
	return x509.ExtKeyUsageClientAuth
}

func ins01ExpectedPin(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s && [32]byte(b) != ([32]byte{})
}

// This is the entire public exchange. It deliberately has no signer,
// credential, nominated endpoint or path.
type ins01Public struct {
	Side, Pair string
	Root       []byte
	Leaves     [ins01RoleCount][]byte
}

type ins01Peer struct {
	public ins01Public
	root   *x509.Certificate
	key    ed25519.PrivateKey
	ids    [ins01RoleCount]tls.Certificate
}

type ins01Remote struct {
	root *x509.Certificate
	pins [ins01RoleCount][32]byte
	keys map[string]bool
}

func newINS01Peer(side, pair string) (*ins01Peer, error) {
	if (side != ins01Installed && side != ins01Operator) || !ins01ExpectedPin(pair) {
		return nil, errINS01Peer
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, errINS01Peer
	}
	p := &ins01Peer{public: ins01Public{Side: side, Pair: pair}, key: key}
	done := false
	defer func() {
		if !done {
			p.close()
		}
	}()
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ins01-" + side, OrganizationalUnit: []string{pair}},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(20 * time.Minute),
		IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign,
	}
	p.public.Root, err = x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		return nil, errINS01Peer
	}
	p.root, err = x509.ParseCertificate(p.public.Root)
	if err != nil {
		return nil, errINS01Peer
	}
	for role := ins01Role(0); role < ins01RoleCount; role++ {
		if role.child() && side == ins01Installed {
			continue
		}
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, errINS01Peer
		}
		p.ids[role].PrivateKey = key
		if err := p.sign(role, pub); err != nil {
			return nil, err
		}
		p.ids[role].Certificate = [][]byte{p.public.Leaves[role]}
	}
	done = true
	return p, nil
}

func (p *ins01Peer) close() {
	clear(p.key)
	for i, c := range p.ids {
		if k, ok := c.PrivateKey.(ed25519.PrivateKey); ok {
			clear(k)
		}
		p.ids[i] = tls.Certificate{}
	}
}

func (p *ins01Peer) sign(r ins01Role, pub ed25519.PublicKey) error {
	if r < 0 || r >= ins01RoleCount || len(pub) != ed25519.PublicKeySize || p.public.Leaves[r] != nil {
		return errINS01Peer
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2 + int64(r)), Subject: pkix.Name{CommonName: r.name()}, DNSNames: []string{r.name()},
		NotBefore: p.root.NotBefore, NotAfter: p.root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{r.usage(p.public.Side)},
	}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, p.root, pub, p.key)
	if err != nil {
		return errINS01Peer
	}
	p.public.Leaves[r] = raw
	return nil
}

func (p ins01Public) ca(pin string) (*x509.Certificate, error) {
	if !ins01ExpectedPin(pin) || ins01Digest(p.Root) != pin || !ins01ExpectedPin(p.Pair) ||
		(p.Side != ins01Installed && p.Side != ins01Operator) {
		return nil, errINS01Peer
	}
	root, err := x509.ParseCertificate(p.Root)
	now := time.Now()
	if err != nil || !root.IsCA || !root.BasicConstraintsValid || !root.MaxPathLenZero ||
		root.KeyUsage != x509.KeyUsageCertSign || root.PublicKeyAlgorithm != x509.Ed25519 ||
		root.Subject.CommonName != "ins01-"+p.Side || !slices.Equal(root.Subject.OrganizationalUnit, []string{p.Pair}) ||
		now.Before(root.NotBefore) || !now.Before(root.NotAfter) || root.NotAfter.Sub(root.NotBefore) > 21*time.Minute ||
		root.CheckSignatureFrom(root) != nil {
		return nil, errINS01Peer
	}
	return root, nil
}

func (r *ins01Remote) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(r.root)
	return pool
}

func (r *ins01Remote) accept(role ins01Role, side string, der []byte) error {
	if role < 0 || role >= ins01RoleCount || r.pins[role] != ([32]byte{}) || len(der) > 4096 {
		return errINS01Peer
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil || leaf.IsCA || leaf.PublicKeyAlgorithm != x509.Ed25519 ||
		leaf.KeyUsage != x509.KeyUsageDigitalSignature || leaf.Subject.CommonName != role.name() ||
		!slices.Equal(leaf.DNSNames, []string{role.name()}) || !slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{role.usage(side)}) ||
		len(leaf.UnknownExtKeyUsage) != 0 || r.keys[string(leaf.RawSubjectPublicKeyInfo)] ||
		leaf.NotBefore.Before(r.root.NotBefore) || leaf.NotAfter.After(r.root.NotAfter) {
		return errINS01Peer
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: r.roots(), DNSName: role.name(), KeyUsages: leaf.ExtKeyUsage}); err != nil {
		return errINS01Peer
	}
	r.pins[role] = sha256.Sum256(der)
	r.keys[string(leaf.RawSubjectPublicKeyInfo)] = true
	return nil
}

func (p *ins01Peer) verify(other ins01Public, pin string) (*ins01Remote, error) {
	if p == nil || p.public.Pair != other.Pair || p.public.Side == other.Side || bytes.Equal(other.Root, p.public.Root) {
		return nil, errINS01Peer
	}
	root, err := other.ca(pin)
	if err != nil || bytes.Equal(root.RawSubjectPublicKeyInfo, p.root.RawSubjectPublicKeyInfo) {
		return nil, errINS01Peer
	}
	r := &ins01Remote{root: root, keys: map[string]bool{string(p.root.RawSubjectPublicKeyInfo): true, string(root.RawSubjectPublicKeyInfo): true}}
	for i, local := range p.ids {
		if p.public.Side == ins01Installed && ins01Role(i).child() {
			continue
		}
		identity, err := upgradegrant.EndpointIdentity(local, ins01Role(i).usage(p.public.Side))
		if err != nil || r.keys[string(identity.Leaf.RawSubjectPublicKeyInfo)] {
			return nil, errINS01Peer
		}
		r.keys[string(identity.Leaf.RawSubjectPublicKeyInfo)] = true
	}
	for i, der := range other.Leaves {
		role := ins01Role(i)
		if other.Side == ins01Installed && role.child() {
			if der != nil {
				return nil, errINS01Peer
			}
		} else if r.accept(role, other.Side, der) != nil {
			return nil, errINS01Peer
		}
	}
	return r, nil
}
