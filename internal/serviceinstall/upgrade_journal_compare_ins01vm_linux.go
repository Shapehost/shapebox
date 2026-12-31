//go:build linux && integration && ins01vm && ins01cycle

package serviceinstall

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Disposable comparison only. Pin a separate empty directory and distinct
// fixture identities before reserving the slot. Neither endpoint opens a
// connection. No intent writer, child launcher or custody callback is here.
type ins01JournalReview struct {
	dir      *os.File
	original upgradeJournalStamp
	channels writerJournalChannels
}

func openINS01Journal() (*ins01JournalReview, error) {
	const path = "/root/ins01vm/intent-review"
	if rootPath(path, true) != nil {
		return nil, ErrRecoveryRequired
	}
	dir, err := os.Open(path)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	stamp, ok := ownerDirectoryStamp(dir)
	entries, err := dir.Readdirnames(1)
	if !ok || err != io.EOF || len(entries) != 0 {
		dir.Close()
		return nil, ErrRecoveryRequired
	}
	publisher, err := ins01JournalEndpoint()
	if err != nil {
		dir.Close()
		return nil, ErrRecoveryRequired
	}
	reader, err := ins01JournalEndpoint()
	if err != nil {
		clear(publisher.Identity.PrivateKey.(ed25519.PrivateKey))
		dir.Close()
		return nil, ErrRecoveryRequired
	}
	return &ins01JournalReview{dir, stamp, writerJournalChannels{publisher, reader}}, nil
}

func (j *ins01JournalReview) close() error {
	clear(j.channels.publisher.Identity.PrivateKey.(ed25519.PrivateKey))
	clear(j.channels.recovery.Identity.PrivateKey.(ed25519.PrivateKey))
	stamp, ok := ownerDirectoryStamp(j.dir)
	if j.dir.Close() != nil || !ok || stamp != j.original {
		return ErrRecoveryRequired
	}
	return nil
}

// Test identities are generated in this process and are never exported.
// Verify both leaf roles locally. This is not a TLS handshake.
func ins01JournalEndpoint() (UpgradeEndpoint, error) {
	var zero UpgradeEndpoint
	now := time.Now()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return zero, err
	}
	defer clear(key)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(10 * time.Minute), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	raw, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	if err != nil {
		return zero, err
	}
	ca, err := x509.ParseCertificate(raw)
	if err != nil {
		return zero, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	leaf := func(n int64, name string, role x509.ExtKeyUsage) (tls.Certificate, error) {
		pub, signer, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return tls.Certificate{}, err
		}
		policy := &x509.Certificate{SerialNumber: big.NewInt(n), DNSNames: []string{name}, NotBefore: root.NotBefore, NotAfter: root.NotAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{role}}
		der, err := x509.CreateCertificate(rand.Reader, policy, ca, pub, key)
		if err != nil {
			clear(signer)
			return tls.Certificate{}, err
		}
		c, err := upgradegrant.EndpointIdentity(tls.Certificate{Certificate: [][]byte{der}, PrivateKey: signer}, role)
		if err == nil {
			_, err = c.Leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: name, KeyUsages: []x509.ExtKeyUsage{role}})
		}
		if err != nil {
			clear(signer)
			return tls.Certificate{}, err
		}
		return c, nil
	}
	server, err := leaf(2, "custodian.test", x509.ExtKeyUsageServerAuth)
	if err != nil {
		return zero, err
	}
	clear(server.PrivateKey.(ed25519.PrivateKey))
	client, err := leaf(3, "operator.test", x509.ExtKeyUsageClientAuth)
	if err != nil {
		return zero, err
	}
	return UpgradeEndpoint{Address: "custodian.test:443", ServerName: "custodian.test", Roots: pool, Identity: client, Peer: sha256.Sum256(server.Leaf.Raw)}, nil
}

// Comparison always leaves the original reservation alive and unspent.
// Only a separate test approval can request the final one-use claim.
func (j *ins01JournalReview) review(ctx context.Context, r writerIntentReservation, v writerIntentTransport, occupied upgradeJournalStamp, key ed25519.PrivateKey, spend bool, source writerJournalSource) string {
	l := r.life
	if l == nil || upgradeReviewExpired(ctx) || l.intact(l.forward) != nil {
		return "decision-life"
	}
	channels, pins, ok := j.channels.prepare(v.review.input.enrolled, occupied, j.original)
	if !ok {
		return "decision-roles"
	}
	msg := pins.message(l.forward, v)
	if len(msg) == 0 || !pins.matchesPendingFiles(r, v, j.dir, channels) || upgradeReviewExpired(ctx) {
		return "decision-pins"
	}
	permit := writerJournalPermit{pins: pins, signature: [ed25519.SignatureSize]byte(ed25519.Sign(key, msg))}
	ticket := permit.ticket(l.forward, v)
	admission := l.scope.admissionTicket(v.scope.intent.approval.trust)
	if len(ticket) == 0 || len(admission) == 0 || permit.matches(l.forward, v, admission) || v.matches(l.forward, v.binding(l.forward), ticket) {
		return "decision-ticket"
	}
	bad := permit
	bad.signature[0] ^= 1
	peer := channels
	peer.publisher.Peer[0] ^= 1
	reader := channels
	reader.recovery.Peer[0] ^= 1
	reused := writerJournalChannels{channels.publisher, channels.publisher}
	swapped := writerJournalChannels{channels.recovery, channels.publisher}
	changed := pins
	changed.occupied.Changed.Nsec++
	if bad.compare(r, v, j.dir, channels) != ErrRecoveryRequired || pins.matchesPendingFiles(r, v, j.dir, peer) ||
		pins.matchesPendingFiles(r, v, j.dir, reader) || pins.matchesPendingFiles(r, v, j.dir, reused) ||
		pins.matchesPendingFiles(r, v, j.dir, swapped) || changed.matchesPendingFiles(r, v, j.dir, channels) || pins.matchesPendingFiles(r, v, l.lease.root, channels) {
		return "decision-negative"
	}
	if upgradeReviewExpired(ctx) || permit.compare(r, v, j.dir, channels) != nil || l.started || l.running || !r.holds(l.forward, v) || upgradeReviewExpired(ctx) {
		return "decision-compare"
	}
	if spend {
		return j.spend(ctx, r, v, permit, channels, source, key)
	}
	return ""
}
