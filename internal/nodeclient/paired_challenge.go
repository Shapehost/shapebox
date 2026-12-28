package nodeclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

var errPairedChallenge = errors.New("paired challenge unavailable")

// PairedChallenge exchanges one bounded challenge under the installed
// identity. The caller verifies the detached signature against its own
// pins. Never enroll, rotate, advance the sequence or persist a refusal.
func (c *Client) PairedChallenge(ctx context.Context, raw []byte) ([]byte, error) {
	if c == nil || ctx == nil || len(raw) == 0 || len(raw) > teardownproof.MaxPairedChallengeBytes {
		return nil, errPairedChallenge
	}
	deadline, ok := ctx.Deadline()
	live := func() bool { return ctx.Err() == nil && time.Now().Before(deadline) }
	if !ok || deadline.After(time.Now().Add(5*time.Minute)) || !live() || !c.identityMu.TryLock() {
		return nil, errPairedChallenge
	}
	defer c.identityMu.Unlock()
	// Close and rotation take identityMu. Do not retain mu over the wire.
	c.mu.Lock()
	var identity pairedIdentityPin
	if !c.pairedIdentityReady(&identity) {
		c.mu.Unlock()
		return nil, errPairedChallenge
	}
	client, tr, err := c.httpClient(true)
	c.mu.Unlock()
	if err != nil {
		return nil, errPairedChallenge
	}
	defer tr.CloseIdleConnections()
	tr.DisableKeepAlives, tr.DisableCompression = true, true
	tr.MaxResponseHeaderBytes = 8 << 10
	tr.Protocols = new(http.Protocols)
	tr.Protocols.SetHTTP1(true)
	tr.DialTLSContext = pairedDialTLS(tr.TLSClientConfig.Clone(), tr.TLSHandshakeTimeout)

	const media = "application/octet-stream"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.cfg.ServerURL+"/v1/nodes/teardown-paired-challenge", bytes.NewReader(bytes.Clone(raw)))
	if err != nil || req.URL.Scheme != "https" || !live() {
		return nil, errPairedChallenge
	}
	req.GetBody = nil
	req.Close = true
	req.Header.Set("Content-Type", media)
	req.Header.Set("Accept", media)
	resp, err := client.Do(req)
	if err != nil {
		return nil, errPairedChallenge
	}
	defer resp.Body.Close()
	types := resp.Header.Values("Content-Type")
	if resp.StatusCode != http.StatusOK || resp.Proto != "HTTP/1.1" || len(types) != 1 || types[0] != media ||
		len(resp.Header.Values("Content-Encoding")) != 0 || resp.Uncompressed || len(resp.Trailer) != 0 ||
		resp.ContentLength >= 0 && resp.ContentLength != ed25519.SignatureSize {
		return nil, errPairedChallenge
	}
	sig, err := io.ReadAll(io.LimitReader(resp.Body, ed25519.SignatureSize+1))
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil || len(sig) != ed25519.SignatureSize || len(resp.Trailer) != 0 || !c.pairedIdentityReady(&identity) || !live() {
		return nil, errPairedChallenge
	}
	return sig, nil
}

type pairedIdentityPin struct {
	dev, ino uint64
	digest   [32]byte
}

// Called under mu. Historical opens can otherwise bypass the marker.
func (c *Client) pairedIdentityReady(pin *pairedIdentityPin) bool {
	if c.lock == nil || c.revoked || c.trust == nil || c.unconfirmed != nil || c.state.Pending != nil ||
		!validNodeID(c.state.NodeID) || c.cfg.ServerURL != c.state.ServerURL || c.cfg.Validate() != nil ||
		c.validateIssued(c.installedIdentity(c.state.NodeID), c.state.KeyPEM) != nil {
		return false
	}
	root, err := pinStateRoot(c.cfg.StateDirectory)
	if err != nil {
		return false
	}
	defer root.Close()
	// Do not accept the absence of a marker under a replacement state
	// directory or after substitution of the lock held by this client.
	intact := func() bool {
		info, err := root.Stat()
		if err != nil || c.stateRootAtOpen == nil || !os.SameFile(info, c.stateRootAtOpen) || info.Mode().Perm()&0077 != 0 {
			return false
		}
		held, err := journalStat(c.lock)
		if err != nil || held.Nlink != 1 || held.Mode&0077 != 0 || int(held.Uid) != os.Geteuid() {
			return false
		}
		named, err := lstatJournalAt(root, "lock")
		return err == nil && named.Dev == held.Dev && named.Ino == held.Ino
	}
	if !intact() || c.checkRevocationMarkerAt(root) != nil {
		return false
	}
	before, err := lstatJournalAt(root, "identity.json")
	if err != nil || before.Nlink != 1 {
		return false
	}
	data, err := readStateSecretAt(root, "identity.json")
	defer clear(data)
	if err != nil {
		return false
	}
	canonical, err := json.Marshal(c.state)
	defer clear(canonical)
	if err != nil || !bytes.Equal(data, canonical) {
		return false
	}
	current := pairedIdentityPin{uint64(before.Dev), uint64(before.Ino), sha256.Sum256(data)}
	if *pin != (pairedIdentityPin{}) && *pin != current {
		return false
	}
	*pin = current
	after, err := lstatJournalAt(root, "identity.json")
	return err == nil && after.Dev == before.Dev && after.Ino == before.Ino && after.Nlink == 1 && c.checkRevocationMarkerAt(root) == nil && intact()
}

// A trusted HTTPS server might omit CertificateRequest. Require the
// handshake to select our installed certificate before sending HTTP bytes.
func pairedDialTLS(config *tls.Config, timeout time.Duration) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		cfg := config.Clone()
		cfg.MaxVersion = tls.VersionTLS13
		cfg.NextProtos = []string{"http/1.1"}
		pair := &cfg.Certificates[0]
		selected := false
		cfg.GetClientCertificate = func(info *tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if err := info.SupportsCertificate(pair); err != nil {
				return nil, errPairedChallenge
			}
			selected = true
			return pair, nil
		}
		dialer := tls.Dialer{Config: cfg, NetDialer: &net.Dialer{Timeout: timeout}}
		conn, err := dialer.DialContext(ctx, network, addr)
		if err != nil {
			return nil, errPairedChallenge
		}
		if !selected {
			conn.Close()
			return nil, errPairedChallenge
		}
		return conn, nil
	}
}
