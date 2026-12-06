package previewgateway

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// CertificateReloadInterval is how often Certificates.Run re-reads the preview
// certificate and key files (SEC-74). It is fixed: reload is the only new
// behaviour and needs no configuration.
const CertificateReloadInterval = time.Minute

// ReadPair reads the preview certificate chain and private key files. It must
// apply the same file checks as startup (protected key, bounded size).
type ReadPair func() (certPEM, keyPEM []byte, err error)

// CheckPair builds a certificate from the files ReadPair returned and applies
// every startup check to it. It must not keep references to its inputs.
type CheckPair func(certPEM, keyPEM []byte) (tls.Certificate, error)

// served is one validated certificate, never modified after it is published.
type served struct {
	cert     *tls.Certificate
	notAfter time.Time
	// sum identifies the file contents the pair was built from.
	sum [sha256.Size]byte
}

// CertificateStatus is what the metrics and logs report about the preview
// certificate. Times are zero when the event has not happened.
type CertificateStatus struct {
	// NotAfter is the served leaf certificate's expiry.
	NotAfter time.Time
	// LastSuccess is when the served pair was loaded (startup or reload).
	LastSuccess time.Time
	// LastFailure is when changed files were last refused.
	LastFailure time.Time
	// Failing is true while the files on disk are not the served pair and
	// could not be loaded: a renewal is not being served.
	Failing bool
}

// Certificates is the preview listener's certificate. The served pair is
// swapped atomically, and only after the replacement passed every startup
// check, so a handshake sees either the old pair or the new one (SEC-74).
type Certificates struct {
	read  ReadPair
	check CheckPair
	now   func() time.Time
	log   io.Writer

	pair   atomic.Pointer[served]
	status atomic.Pointer[CertificateStatus]

	// mu serializes Reload; refused remembers the last refused input so an
	// unchanged bad file is logged once, not every interval. waiting is the
	// refused pair when only its validity period refused it: the clock, not
	// the files, decides when it may be served, so it is checked again.
	mu      sync.Mutex
	refused string
	waiting *served
}

var errNoCertificate = errors.New("preview certificate unavailable")

// NewCertificates loads the initial pair. An error refuses startup exactly as
// before reload existed.
func NewCertificates(read ReadPair, check CheckPair, now func() time.Time, log io.Writer) (*Certificates, error) {
	if read == nil || check == nil || now == nil || log == nil {
		return nil, errNoCertificate
	}
	c := &Certificates{read: read, check: check, now: now, log: log}
	certPEM, keyPEM, err := read()
	if err != nil {
		return nil, err
	}
	p, err := c.build(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	c.pair.Store(p)
	c.status.Store(&CertificateStatus{NotAfter: p.notAfter, LastSuccess: now()})
	return c, nil
}

// StaticCertificate serves one certificate without reloading (tests and
// callers that load their own material).
func StaticCertificate(cert tls.Certificate) *Certificates {
	c := &Certificates{}
	p := &served{cert: &cert}
	if leaf, e := leafOf(&cert); e == nil {
		p.notAfter = leaf.NotAfter
	}
	c.pair.Store(p)
	c.status.Store(&CertificateStatus{NotAfter: p.notAfter})
	return c
}

func digest(certPEM, keyPEM []byte) [sha256.Size]byte {
	h := sha256.New()
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(certPEM)))
	h.Write(n[:])
	h.Write(certPEM)
	h.Write(keyPEM)
	var sum [sha256.Size]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func leafOf(cert *tls.Certificate) (*x509.Certificate, error) {
	if cert.Leaf != nil {
		return cert.Leaf, nil
	}
	if len(cert.Certificate) == 0 {
		return nil, errNoCertificate
	}
	return x509.ParseCertificate(cert.Certificate[0])
}

// build runs every check on the files before anything is published.
func (c *Certificates) build(certPEM, keyPEM []byte) (*served, error) {
	sum := digest(certPEM, keyPEM)
	cert, err := c.check(certPEM, keyPEM)
	if err != nil {
		return nil, err
	}
	leaf, err := leafOf(&cert)
	if err != nil {
		return nil, errNoCertificate
	}
	cert.Leaf = leaf
	return &served{cert: &cert, notAfter: leaf.NotAfter, sum: sum}, nil
}

// Current is the pair every new handshake is offered.
func (c *Certificates) Current() *tls.Certificate {
	if p := c.pair.Load(); p != nil {
		return p.cert
	}
	return nil
}

// Status is a consistent snapshot for metrics.
func (c *Certificates) Status() CertificateStatus {
	if s := c.status.Load(); s != nil {
		return *s
	}
	return CertificateStatus{}
}

func (c *Certificates) setStatus(f func(*CertificateStatus)) {
	s := c.Status()
	f(&s)
	c.status.Store(&s)
}

// ShortID is a public identifier of a served certificate: the first 12 hex
// characters of the SHA-256 of its leaf DER. No key material.
func ShortID(cert *tls.Certificate) string {
	if cert == nil || len(cert.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Certificate[0])
	return hex.EncodeToString(sum[:6])
}

// Reload re-reads both files. Unchanged files do nothing. Changed files are
// published only after every startup check passed and, unlike startup, only
// while the leaf is valid at the injected clock; a refusal keeps the old
// pair, is logged once per distinct input and marks the status failing.
// It reports whether a new pair is now served.
func (c *Certificates) Reload() (bool, error) {
	if c.read == nil {
		return false, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	certPEM, keyPEM, err := c.read()
	if err != nil {
		// A held pair is only ever served for the files it was built from,
		// and those must be read again first; drop it with its key.
		c.waiting = nil
		c.refuse("read:"+err.Error(), err)
		return false, err
	}
	sum := digest(certPEM, keyPEM)
	cur := c.pair.Load()
	if cur != nil && sum == cur.sum {
		// The files are the served pair again (for example a refused
		// renewal was reverted): nothing is pending.
		c.refused, c.waiting = "", nil
		if c.Status().Failing {
			c.setStatus(func(s *CertificateStatus) { s.Failing = false })
		}
		return false, nil
	}
	key := "sum:" + hex.EncodeToString(sum[:])
	now := c.now()
	var p *served
	if c.refused == key {
		// The same refused files; the checks are deterministic, except the
		// validity period of a pair that passed every other check.
		if c.waiting == nil || validAt(c.waiting, now) != nil {
			return false, errRefusedAgain
		}
		p = c.waiting
	} else {
		c.waiting = nil
		if p, err = c.build(certPEM, keyPEM); err != nil {
			c.refuse(key, err)
			return false, err
		}
		// Reload only: startup serves an expired pair and warns, as before
		// reload existed, but a reload must not replace the served pair
		// with one browsers refuse.
		if err := validAt(p, now); err != nil {
			c.refuse(key, err)
			if now.Before(p.cert.Leaf.NotBefore) {
				// Held only while these exact files stay on disk (the
				// refused key is their digest, and any other content or a
				// read error drops it); every check but the clock has
				// passed and is deterministic in the bytes, which are read
				// again, through the file checks, before it is served.
				c.waiting = p
			}
			return false, err
		}
	}
	c.pair.Store(p)
	c.refused, c.waiting = "", nil
	c.setStatus(func(s *CertificateStatus) {
		s.NotAfter, s.LastSuccess, s.Failing = p.notAfter, now, false
	})
	fmt.Fprintf(c.log, "preview TLS certificate %s reloaded (not after %s, %d days left)\n", ShortID(p.cert), p.notAfter.UTC().Format(time.RFC3339), int(p.notAfter.Sub(now)/(24*time.Hour)))
	return true, nil
}

// validAt refuses a leaf that is expired (NotAfter <= now) or not yet valid
// (NotBefore > now) at now.
func validAt(p *served, now time.Time) error {
	leaf := p.cert.Leaf
	switch {
	case !now.Before(leaf.NotAfter):
		return fmt.Errorf("new preview TLS certificate %s expired at %s", ShortID(p.cert), leaf.NotAfter.UTC().Format(time.RFC3339))
	case now.Before(leaf.NotBefore):
		return fmt.Errorf("new preview TLS certificate %s is not valid before %s", ShortID(p.cert), leaf.NotBefore.UTC().Format(time.RFC3339))
	}
	return nil
}

var errRefusedAgain = errors.New("preview TLS files unchanged since refused")

func (c *Certificates) refuse(key string, err error) {
	now := c.now()
	if c.refused != key {
		c.refused = key
		c.setStatus(func(s *CertificateStatus) { s.LastFailure, s.Failing = now, true })
		fmt.Fprintf(c.log, "Warning: preview TLS reload refused, still serving %s: %v; see docs/runbooks/alerts.md#agentscloudpreviewcertificatereloadfailing\n", ShortID(c.Current()), err)
	}
}

// Run reloads every interval until ctx ends.
func (c *Certificates) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.Reload()
		}
	}
}
