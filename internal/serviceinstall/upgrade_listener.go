//go:build linux || darwin

package serviceinstall

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
	"golang.org/x/sys/unix"
)

// UpgradeListener borrows an exclusively supervised TCP listener bound to
// one reviewed address. The supervisor owns the socket and trust material
// and serializes calls. Neither endpoint selects its scope from the network.
type UpgradeListener struct {
	Listener *net.TCPListener
	Identity tls.Certificate
	Roots    *x509.CertPool
	Peer     [32]byte
}

func (l UpgradeListener) config(protocol string) (*tls.Config, error) {
	if l.Listener == nil || l.Roots == nil || l.Roots.Equal(x509.NewCertPool()) || l.Peer == ([32]byte{}) {
		return nil, ErrRecoveryRequired
	}
	// Addr alone can still return a cached address after Close.
	raw, err := l.Listener.SyscallConn()
	if err != nil || raw.Control(func(uintptr) {}) != nil {
		return nil, ErrRecoveryRequired
	}
	addr, ok := l.Listener.Addr().(*net.TCPAddr)
	if !ok || addr == nil || addr.IP.IsUnspecified() || addr.IP.IsMulticast() || addr.Port == 0 {
		return nil, ErrRecoveryRequired
	}
	id, err := upgradegrant.EndpointIdentity(l.Identity, x509.ExtKeyUsageServerAuth)
	if err != nil || sha256.Sum256(id.Certificate[0]) == l.Peer {
		return nil, ErrRecoveryRequired
	}
	return &tls.Config{
		Certificates: []tls.Certificate{id}, ClientCAs: l.Roots.Clone(), ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13, NextProtos: []string{protocol}, SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if state.NegotiatedProtocol != protocol || len(state.PeerCertificates) == 0 || sha256.Sum256(state.PeerCertificates[0].Raw) != l.Peer {
				return ErrRecoveryRequired
			}
			return nil
		},
	}, nil
}

func (l UpgradeListener) accept(ctx context.Context, protocol string) (*tls.Conn, error) {
	if upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	until, bounded := ctx.Deadline()
	if !bounded {
		return nil, ErrRecoveryRequired
	}
	if max := time.Now().Add(180 * time.Second); max.Before(until) {
		until = max
	}
	cfg, err := l.config(protocol)
	if err != nil || l.Listener.SetDeadline(until) != nil {
		return nil, ErrRecoveryRequired
	}
	// Wait for any racing deadline callback before returning the listener
	// to its owner. A late interrupt must not cancel the next custody read.
	interrupted := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		l.Listener.SetDeadline(time.Now())
		close(interrupted)
	})
	conn, err := l.Listener.AcceptTCP()
	if !stop() {
		<-interrupted
	}
	reset := l.Listener.SetDeadline(time.Time{})
	if err != nil || reset != nil || upgradeReviewExpired(ctx) || !time.Now().Before(until) {
		if conn != nil {
			conn.Close()
		}
		return nil, ErrRecoveryRequired
	}
	server := tls.Server(conn, cfg)
	handshake, done := context.WithDeadline(ctx, until)
	defer done()
	if server.HandshakeContext(handshake) != nil || upgradeReviewExpired(handshake) {
		conn.Close()
		return nil, ErrRecoveryRequired
	}
	return server, nil
}

// AcceptInstaller accepts one operator for the installer startup window.
// The caller must arm the exact registration before dispatch.
func (l UpgradeListener) AcceptInstaller(ctx context.Context) (*upgradegrant.OperatorStream, error) {
	conn, err := l.accept(ctx, upgradegrant.OperatorALPN)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	stream, err := upgradegrant.OpenOperatorStream(ctx, conn, l.Peer)
	if err != nil {
		return nil, ErrRecoveryRequired
	}
	return stream, nil
}

// ServePin handles one custodian operation. The supervisor grants the
// publication role independently of the request and owns the directory.
func (l UpgradeListener) ServePin(ctx context.Context, dir *os.File, node, plan string, allowPublish bool) error {
	return l.servePin(ctx, dir, node, plan, allowPublish, confirmationPin)
}

// ServeWitnessPin handles one health digest request. The supervisor selects
// the witness role and its private directory before accepting a connection.
func (l UpgradeListener) ServeWitnessPin(ctx context.Context, dir *os.File, node, plan string, allowPublish bool) error {
	return l.servePin(ctx, dir, node, plan, allowPublish, witnessPin)
}

// ServeIntentPin handles one reservation request. The custodian selects
// the role, directory and access mode before accepting a connection.
func (l UpgradeListener) ServeIntentPin(ctx context.Context, dir *os.File, node, plan string, allowPublish bool) error {
	return l.servePin(ctx, dir, node, plan, allowPublish, intentPin)
}

func (l UpgradeListener) servePin(ctx context.Context, dir *os.File, node, plan string, allowPublish bool, role pinRole) error {
	if dir == nil || !upgradeID.MatchString(node) || !validHash(plan) || upgradeReviewExpired(ctx) {
		return ErrRecoveryRequired
	}
	before, err := retirementOpened(dir, true)
	if err != nil {
		return ErrRecoveryRequired
	}
	// A read-only listener may be armed before the separate publisher
	// creates this pin. Only a genuinely absent entry permits a directory
	// timestamp change while waiting. A writer always needs a stable parent.
	var st unix.Stat_t
	name := operatorPinStore{plan: plan, role: role}.filename()
	pending := !allowPublish && unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) == unix.ENOENT
	conn, err := l.accept(ctx, upgradegrant.CustodyALPN)
	if err != nil {
		return ErrRecoveryRequired
	}
	stream, err := upgradegrant.OpenCustodyStream(ctx, conn, l.Peer)
	if err != nil {
		return ErrRecoveryRequired
	}
	after, err := retirementOpened(dir, true)
	if err != nil || after.dev != before.dev || after.ino != before.ino || !pending && after != before {
		stream.Close()
		return ErrRecoveryRequired
	}
	return serveScopedPin(ctx, stream, dir, node, plan, allowPublish, role)
}

// ServeObservation accepts one request on a dedicated observer socket.
// Provision the registration and read-only sampler independently of the installer.
func (l UpgradeListener) ServeObservation(ctx context.Context, r upgradegrant.RollbackHeartbeatRegistration, observe func(context.Context) (string, error)) error {
	if observe == nil || !r.Valid() || upgradeReviewExpired(ctx) || time.Now().Before(r.RollbackIntent) || !time.Now().Before(r.Expires) {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithDeadline(ctx, r.Expires)
	defer cancel()
	conn, err := l.accept(step, upgradegrant.ObservationALPN)
	if err != nil || upgradegrant.ServeObservation(step, conn, l.Peer, r, observe) != nil {
		return ErrRecoveryRequired
	}
	return nil
}

// ServeObservationReady accepts one preflight on the observer's socket.
// Subsequent samples require a different protocol and fresh connections.
func (l UpgradeListener) ServeObservationReady(ctx context.Context, r upgradegrant.RollbackHeartbeatRegistration, ready func(context.Context) error) error {
	if ready == nil || !r.Valid() || upgradeReviewExpired(ctx) || time.Now().Before(r.RollbackIntent) || !time.Now().Before(r.Expires) {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithDeadline(ctx, r.Expires)
	defer cancel()
	conn, err := l.accept(step, upgradegrant.ObservationReadyALPN)
	if err != nil || upgradegrant.ServeObservationReady(step, conn, l.Peer, r, ready) != nil {
		return ErrRecoveryRequired
	}
	return nil
}

// ServeConfirmation answers one witness request from the operator host.
// The supervisor supplies a read-only archive and the reviewed registration.
// The archive may receive its confirmation while the listener waits.
func (l UpgradeListener) ServeConfirmation(ctx context.Context, r upgradegrant.RollbackHeartbeatRegistration, archive OperatorConfirmationArchive) error {
	if upgradeReviewExpired(ctx) || !r.Valid() || time.Now().Before(r.RollbackIntent) || !time.Now().Before(r.Expires) ||
		archive.Publish != nil || archive.Current == nil || archive.Directory == nil || archive.Node != r.Node || archive.Plan != r.Binding.PlanSHA256 ||
		r.Certificate == l.Peer || len(l.Identity.Certificate) == 0 || r.Certificate == sha256.Sum256(l.Identity.Certificate[0]) {
		return ErrRecoveryRequired
	}
	dir := archive.Directory
	initial, err := retirementOpened(dir, true)
	if err != nil {
		return ErrRecoveryRequired
	}
	step, cancel := context.WithDeadline(ctx, r.Expires)
	defer cancel()
	conn, err := l.accept(step, upgradegrant.ConfirmationALPN)
	if err != nil {
		return ErrRecoveryRequired
	}
	load := func(window context.Context) (upgradegrant.RollbackHeartbeatConfirmation, error) {
		var zero upgradegrant.RollbackHeartbeatConfirmation
		before, err := retirementOpened(dir, true)
		if err != nil || before.dev != initial.dev || before.ino != initial.ino {
			return zero, ErrRecoveryRequired
		}
		// Include both independent custody reads in the file stability check.
		name := archive.Plan + ".confirmation"
		file, err := privateEntryNamed(dir, name, false, operatorConfirmationLimit)
		if err != nil || file.dev != before.dev {
			return zero, ErrRecoveryRequired
		}
		c, err := archive.Load(window)
		if err != nil {
			return zero, ErrRecoveryRequired
		}
		again, err := privateEntryNamed(dir, name, false, operatorConfirmationLimit)
		after, statErr := retirementOpened(dir, true)
		if err != nil || statErr != nil || again != file || after != before || upgradeReviewExpired(window) {
			return zero, ErrRecoveryRequired
		}
		return c, nil
	}
	if upgradegrant.ServeConfirmation(step, conn, l.Peer, r, load) != nil {
		return ErrRecoveryRequired
	}
	return nil
}

// PrepareConfirmation snapshots a prebound operator listener before the
// installer is contacted. Reserve both leaf pins across the whole attempt.
func (l UpgradeListener) PrepareConfirmation(pins map[[32]byte]bool) (UpgradeListener, error) {
	cfg, err := l.config(upgradegrant.ConfirmationALPN)
	if err != nil || pins == nil {
		return UpgradeListener{}, ErrRecoveryRequired
	}
	local := sha256.Sum256(cfg.Certificates[0].Certificate[0])
	if pins[l.Peer] || pins[local] {
		return UpgradeListener{}, ErrRecoveryRequired
	}
	l.Identity, l.Roots = cfg.Certificates[0], cfg.ClientCAs
	pins[local], pins[l.Peer] = true, true
	return l, nil
}
