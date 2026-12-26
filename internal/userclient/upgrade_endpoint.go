//go:build linux || darwin

package userclient

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/shapehost/shapebox/internal/serviceinstall"
	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// UpgradeEndpoint is provisioned by the operator independently of the
// installer proposal. Peer is the SHA-256 of the remote leaf DER.
type UpgradeEndpoint struct {
	Address, ServerName string
	Roots               *x509.CertPool
	Identity            tls.Certificate
	Peer                [32]byte
}

// UpgradeOperatorConfig belongs to one startup. Only rollback needs the
// private archive, custodian connection and independent invocation observer.
type UpgradeOperatorConfig struct {
	Installer, Custodian UpgradeEndpoint
	Archive              *os.File
	Observe              func(context.Context) (string, error)
}

var upgradeDNSLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func upgradeEndpointHost(name string) bool {
	if net.ParseIP(name) != nil {
		return true
	}
	name = strings.TrimSuffix(name, ".")
	if len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if !upgradeDNSLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// Prepare the credentials before opening either connection. Preserve the
// reviewed certificate bytes and trust roots across all custodian reads.
func (e *UpgradeEndpoint) prepare(pins map[[32]byte]bool) error {
	host, port, err := net.SplitHostPort(e.Address)
	if err != nil || !upgradeEndpointHost(host) || !upgradeEndpointHost(e.ServerName) ||
		e.Roots == nil || e.Roots.Equal(x509.NewCertPool()) || e.Peer == ([32]byte{}) || pins[e.Peer] || len(e.Identity.Certificate) == 0 {
		return errCoordinator
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
		return errCoordinator
	}
	key, ok := e.Identity.PrivateKey.(crypto.Signer)
	if !ok || reflect.ValueOf(key).Kind() == reflect.Pointer && reflect.ValueOf(key).IsNil() {
		return errCoordinator
	}
	// Ed25519.Public slices the private key directly. Reject truncated
	// provisioned bytes before asking the signer for its public key.
	switch ed := key.(type) {
	case ed25519.PrivateKey:
		if len(ed) != ed25519.PrivateKeySize {
			return errCoordinator
		}
	case *ed25519.PrivateKey:
		if len(*ed) != ed25519.PrivateKeySize {
			return errCoordinator
		}
	}
	chain := make([][]byte, len(e.Identity.Certificate))
	for i, raw := range e.Identity.Certificate {
		chain[i] = bytes.Clone(raw)
		cert, err := x509.ParseCertificate(chain[i])
		now := time.Now()
		if err != nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return errCoordinator
		}
		if i == 0 {
			e.Identity.Leaf = cert
		}
	}
	leaf := e.Identity.Leaf
	local := sha256.Sum256(leaf.Raw)
	public, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil || !bytes.Equal(public, leaf.RawSubjectPublicKeyInfo) || pins[local] || local == e.Peer ||
		leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		len(leaf.ExtKeyUsage)+len(leaf.UnknownExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return errCoordinator
	}
	pins[local], pins[e.Peer] = true, true
	e.Identity.Certificate = chain
	e.Roots = e.Roots.Clone()
	return nil
}

// The stream constructor owns the handshake and connection lifetime. Check
// the peer pin during TLS verification as well, before sending client identity.
func (e UpgradeEndpoint) dial(ctx context.Context, protocol string) (*tls.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", e.Address)
	if err != nil {
		return nil, errCoordinator
	}
	return tls.Client(conn, &tls.Config{
		MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
		RootCAs: e.Roots, ServerName: e.ServerName, NextProtos: []string{protocol},
		Certificates: []tls.Certificate{e.Identity},
		VerifyConnection: func(state tls.ConnectionState) error {
			if state.NegotiatedProtocol != protocol || len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].Raw) != e.Peer {
				return errCoordinator
			}
			return nil
		},
	}), nil
}

func (e UpgradeEndpoint) openCustody(ctx context.Context) (*upgradegrant.CustodyStream, error) {
	conn, err := e.dial(ctx, upgradegrant.CustodyALPN)
	if err != nil {
		return nil, err
	}
	return upgradegrant.OpenCustodyStream(ctx, conn, e.Peer)
}

// RunUpgradeOperator serves a single independently reviewed startup from
// the operator host. Keep exclusive use of the client and the archive
// descriptor until return. A lost reply must not be retried.
func (c *Client) RunUpgradeOperator(ctx context.Context, reviewed upgradegrant.CoordinationRegistration, cfg UpgradeOperatorConfig) error {
	if c == nil || ctx == nil || ctx.Err() != nil || !reviewed.Valid() || c.authenticated() != nil {
		return errCoordinator
	}
	var enrolled [32]byte
	var intent, expires time.Time
	if reviewed.Forward != nil {
		if cfg.Observe != nil || cfg.Archive != nil || !reflect.ValueOf(cfg.Custodian).IsZero() {
			return errCoordinator
		}
		r := *reviewed.Forward
		reviewed.Forward = &r
		enrolled, intent, expires = r.Certificate, r.Intent, r.Expires
	} else {
		if cfg.Observe == nil || cfg.Archive == nil {
			return errCoordinator
		}
		r := *reviewed.Rollback
		reviewed.Rollback = &r
		enrolled, intent, expires = r.Certificate, r.RollbackIntent, r.Expires
	}
	pins := map[[32]byte]bool{enrolled: true}
	if cfg.Installer.prepare(pins) != nil || reviewed.Rollback != nil && cfg.Custodian.prepare(pins) != nil {
		return errCoordinator
	}
	window, review, done, err := c.operatorReview(ctx, intent, expires)
	if err != nil {
		return errCoordinator
	}
	defer done()
	start, cancel := context.WithDeadline(ctx, window.until)
	defer cancel()
	var retain func(context.Context, upgradegrant.RollbackHeartbeatConfirmation) error
	if r := reviewed.Rollback; r != nil {
		client := serviceinstall.OperatorPinClient{Node: r.Node, Plan: r.Binding.PlanSHA256, Open: cfg.Custodian.openCustody}
		retain, err = client.PrepareRetention(start, cfg.Archive, *r)
		if err != nil {
			return errCoordinator
		}
	}
	conn, err := cfg.Installer.dial(review, upgradegrant.OperatorALPN)
	if err != nil {
		return errCoordinator
	}
	// Bound the initial handshake by the review deadline. Once established,
	// the stream stays live through the original startup window.
	if conn.HandshakeContext(review) != nil {
		conn.NetConn().Close()
		return errCoordinator
	}
	stream, err := upgradegrant.OpenOperatorStream(start, conn, cfg.Installer.Peer)
	if err != nil {
		return errCoordinator
	}
	if review.Err() != nil || c.session != window.session || c.cfg.Origin != window.session.Origin {
		stream.Close()
		return errCoordinator
	}
	return c.ServeUpgradeOperator(start, stream, reviewed, cfg.Observe, retain)
}
