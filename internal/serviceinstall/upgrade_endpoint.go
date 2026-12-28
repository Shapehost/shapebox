//go:build linux || darwin

package serviceinstall

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"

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

var errUpgradeEndpoint = errors.New("upgrade heartbeat coordination failed")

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

// Prepare validates and copies the endpoint trust material. Share a non-nil
// set of reserved pins across all endpoints for the same attempt. Both
// certificate pins are added only after all checks pass.
func (e *UpgradeEndpoint) Prepare(pins map[[32]byte]bool) error {
	if e == nil || pins == nil {
		return errUpgradeEndpoint
	}
	host, port, err := net.SplitHostPort(e.Address)
	if err != nil || !upgradeEndpointHost(host) || !upgradeEndpointHost(e.ServerName) ||
		e.Roots == nil || e.Roots.Equal(x509.NewCertPool()) || e.Peer == ([32]byte{}) || pins[e.Peer] || len(e.Identity.Certificate) == 0 {
		return errUpgradeEndpoint
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != port {
		return errUpgradeEndpoint
	}
	identity, err := upgradegrant.EndpointIdentity(e.Identity, x509.ExtKeyUsageClientAuth)
	if err != nil {
		return errUpgradeEndpoint
	}
	local := sha256.Sum256(identity.Leaf.Raw)
	if pins[local] || local == e.Peer {
		return errUpgradeEndpoint
	}
	pins[local], pins[e.Peer] = true, true
	e.Identity = identity
	e.Roots = e.Roots.Clone()
	return nil
}

// Dial connects a prepared endpoint. The stream constructor owns the TLS
// handshake and connection lifetime. Verify the peer pin before sending
// the client identity.
func (e UpgradeEndpoint) Dial(ctx context.Context, protocol string) (*tls.Conn, error) {
	if upgradeReviewExpired(ctx) || protocol == "" {
		return nil, errUpgradeEndpoint
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", e.Address)
	if err != nil {
		return nil, errUpgradeEndpoint
	}
	return tls.Client(conn, &tls.Config{
		MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true,
		RootCAs: e.Roots, ServerName: e.ServerName, NextProtos: []string{protocol},
		Certificates: []tls.Certificate{e.Identity},
		VerifyConnection: func(state tls.ConnectionState) error {
			if state.NegotiatedProtocol != protocol || len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].Raw) != e.Peer {
				return errUpgradeEndpoint
			}
			return nil
		},
	}), nil
}

// OpenCustody opens a fresh custodian stream on a prepared endpoint.
func (e UpgradeEndpoint) OpenCustody(ctx context.Context) (*upgradegrant.CustodyStream, error) {
	conn, err := e.Dial(ctx, upgradegrant.CustodyALPN)
	if err != nil {
		return nil, err
	}
	return upgradegrant.OpenCustodyStream(ctx, conn, e.Peer)
}

// ConfirmationReader prepares a witness connection without a user session.
// The supervisor supplies the independent registration and reserves the pins
// of the installer and custody channels. Each sample opens a fresh session.
func (e UpgradeEndpoint) ConfirmationReader(r upgradegrant.RollbackHeartbeatRegistration, reserved ...[32]byte) (func(context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error), error) {
	if len(reserved) < 4 {
		return nil, errUpgradeEndpoint
	}
	pins := map[[32]byte]bool{r.Certificate: true}
	for _, pin := range reserved {
		if pin == ([32]byte{}) || pins[pin] {
			return nil, errUpgradeEndpoint
		}
		pins[pin] = true
	}
	if !r.Valid() || time.Now().Before(r.RollbackIntent) || !time.Now().Before(r.Expires) || e.Prepare(pins) != nil {
		return nil, errUpgradeEndpoint
	}
	return func(ctx context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) {
		var zero upgradegrant.RollbackHeartbeatConfirmation
		if ctx == nil || ctx.Err() != nil {
			return zero, errUpgradeEndpoint
		}
		if _, ok := ctx.Deadline(); !ok || time.Now().Before(r.RollbackIntent) || !time.Now().Before(r.Expires) {
			return zero, errUpgradeEndpoint
		}
		step, cancel := context.WithDeadline(ctx, r.Expires)
		defer cancel()
		conn, err := e.Dial(step, upgradegrant.ConfirmationALPN)
		if err != nil {
			return zero, errUpgradeEndpoint
		}
		c, err := upgradegrant.ReadConfirmation(step, conn, e.Peer, r)
		if err != nil || step.Err() != nil {
			return zero, errUpgradeEndpoint
		}
		return c, nil
	}, nil
}
