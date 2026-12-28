package upgradegrant

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"sync/atomic"
	"time"
)

// Both endpoints independently pin the registration before dispatch.
// The abstract name is public. Authentication comes from the kernel peer
// checks and the installer's comparison with the live systemd process.
type rollbackWindow struct {
	parent       context.Context
	deadline     time.Time
	registration RollbackHeartbeatRegistration
	digest       string
}

func newRollbackWindow(ctx context.Context, r RollbackHeartbeatRegistration) (rollbackWindow, error) {
	if ctx == nil || ctx.Err() != nil || !r.Valid() {
		return rollbackWindow{}, errStartChannel
	}
	deadline, ok := ctx.Deadline()
	now := time.Now()
	if !ok || now.Before(r.RollbackIntent) {
		return rollbackWindow{}, errStartChannel
	}
	if limit := now.Add(180 * time.Second); limit.Before(deadline) {
		deadline = limit
	}
	if r.Expires.Before(deadline) {
		deadline = r.Expires
	}
	if !now.Before(deadline) {
		return rollbackWindow{}, errStartChannel
	}
	r.Intent, r.RollbackIntent, r.Expires = r.Intent.UTC(), r.RollbackIntent.UTC(), r.Expires.UTC()
	raw, err := json.Marshal(r)
	if err != nil {
		return rollbackWindow{}, errStartChannel
	}
	sum := sha256.Sum256(raw)
	return rollbackWindow{ctx, deadline, r, hex.EncodeToString(sum[:])}, nil
}

func (w rollbackWindow) address() string { return "@shapebox-rollback-v1-" + w.digest }

func (w rollbackWindow) step(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if w.parent == nil || w.parent.Err() != nil || ctx == nil || ctx.Err() != nil || !time.Now().Before(w.deadline) {
		return nil, nil, errStartChannel
	}
	step, cancel := context.WithDeadline(ctx, w.deadline)
	stop := context.AfterFunc(w.parent, cancel)
	return step, func() { stop(); cancel() }, nil
}

// RollbackChannel accepts just one service connection. Keep the original
// context live until release and close the channel on every path.
type RollbackChannel struct {
	listener *StartChannel
	window   rollbackWindow
}

func ListenRollback(ctx context.Context, r RollbackHeartbeatRegistration) (*RollbackChannel, error) {
	return serviceAccounts().listenRollback(ctx, r)
}

func (a startAccounts) listenRollback(ctx context.Context, r RollbackHeartbeatRegistration) (*RollbackChannel, error) {
	w, err := newRollbackWindow(ctx, r)
	if err != nil || os.Geteuid() != int(a.installerUID) || os.Getegid() != int(a.installerGID) {
		return nil, errStartChannel
	}
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: w.address(), Net: "unixpacket"})
	if err != nil {
		return nil, errStartChannel
	}
	l.SetUnlinkOnClose(false)
	if ctx.Err() != nil {
		l.Close()
		return nil, errStartChannel
	}
	return &RollbackChannel{&StartChannel{listener: l, accounts: a}, w}, nil
}

func (s *RollbackChannel) Close() error {
	if s == nil {
		return nil
	}
	return s.listener.Close()
}

// A dedicated peer keeps its original descriptor for the whole window.
// Never transfer it. Copies share the authorization and release claims.
type rollbackSession struct {
	window                        rollbackWindow
	conn                          *net.UnixConn
	accounts                      startAccounts
	nodePID, installerPID         int
	invocation                    string
	authorizedAt                  time.Time
	claimed, authorized, finished atomic.Bool
}

type RollbackPeer struct{ session *rollbackSession }
type RollbackAgent struct{ session *rollbackSession }

func (p *RollbackPeer) Close() error {
	if p == nil || p.session == nil {
		return nil
	}
	return p.session.conn.Close()
}

func (a *RollbackAgent) Close() error {
	if a == nil || a.session == nil {
		return nil
	}
	return a.session.conn.Close()
}

// Accept returns the kernel peer PID. The installer must compare it with
// the independently observed service invocation before calling Authorize.
func (s *RollbackChannel) Accept(ctx context.Context) (*RollbackPeer, int, error) {
	if s == nil || s.listener == nil {
		return nil, 0, errStartChannel
	}
	step, cancel, err := s.window.step(ctx)
	if err != nil {
		s.Close()
		return nil, 0, errStartChannel
	}
	defer cancel()
	conn, pid, err := s.listener.Accept(step)
	if err != nil {
		return nil, 0, errStartChannel
	}
	if step.Err() != nil || s.window.parent.Err() != nil {
		conn.Close()
		return nil, 0, errStartChannel
	}
	return &RollbackPeer{&rollbackSession{window: s.window, conn: conn, accounts: s.listener.accounts, nodePID: pid, installerPID: os.Getpid()}}, pid, nil
}

func (s *rollbackSession) check(ctx context.Context, installer bool) (func(), error) {
	a := s.accounts
	uid, gid, pid := a.installerUID, a.installerGID, s.installerPID
	peerUID, peerGID, peerPID := a.nodeUID, a.nodeGID, s.nodePID
	if !installer {
		uid, gid, pid, peerUID, peerGID, peerPID = peerUID, peerGID, peerPID, uid, gid, pid
	}
	if os.Geteuid() != int(uid) || os.Getegid() != int(gid) || os.Getpid() != pid {
		return nil, errStartChannel
	}
	got, stop, err := publicationPeer(ctx, s.conn, peerUID, peerGID)
	if err != nil {
		return nil, errStartChannel
	}
	if got != peerPID {
		stop()
		return nil, errStartChannel
	}
	return func() { stop() }, nil
}

type rollbackPacket struct {
	Kind         string `json:"kind"`
	Registration string `json:"registration_sha256"`
	PID          int    `json:"pid"`
	Invocation   string `json:"invocation"`
	Challenge    string `json:"challenge"`
}

func (s *rollbackSession) send(ctx context.Context, kind, challenge string, final bool) error {
	raw, err := json.Marshal(rollbackPacket{kind, s.window.digest, s.nodePID, s.invocation, challenge})
	if err != nil || len(raw) > publicationLimit || ctx.Err() != nil || s.window.parent.Err() != nil {
		return errStartChannel
	}
	n, err := s.conn.Write(raw)
	if err != nil || n != len(raw) || final && s.conn.CloseWrite() != nil || ctx.Err() != nil || s.window.parent.Err() != nil {
		return errStartChannel
	}
	return nil
}

func (s *rollbackSession) read(ctx context.Context, kind string, final bool) (string, error) {
	var buf [publicationLimit + 1]byte
	n, err := s.conn.Read(buf[:])
	var p rollbackPacket
	if err != nil || n == 0 || n > publicationLimit || json.Unmarshal(buf[:n], &p) != nil || !receiptDigest.MatchString(p.Challenge) || p != (rollbackPacket{kind, s.window.digest, s.nodePID, s.invocation, p.Challenge}) {
		return "", errStartChannel
	}
	raw, err := json.Marshal(p)
	if err != nil || !bytes.Equal(raw, buf[:n]) {
		return "", errStartChannel
	}
	if final {
		if n, err := s.conn.Read(buf[:]); n != 0 || err != io.EOF {
			return "", errStartChannel
		}
	}
	if ctx.Err() != nil || s.window.parent.Err() != nil {
		return "", errStartChannel
	}
	return p.Challenge, nil
}

// Authorize permits the first ordinary heartbeat only. The operator must
// already have registered its exact pins with the control plane.
func (p *RollbackPeer) Authorize(ctx context.Context, pid int, invocation string) error {
	if p == nil || p.session == nil || !p.session.claimed.CompareAndSwap(false, true) {
		return errStartChannel
	}
	s := p.session
	defer func() {
		if !s.authorized.Load() {
			p.Close()
		}
	}()
	if pid != s.nodePID || !ValidServiceInvocation(invocation) {
		return errStartChannel
	}
	step, cancel, err := s.window.step(ctx)
	if err != nil {
		return errStartChannel
	}
	defer cancel()
	stop, err := s.check(step, true)
	if err != nil {
		return errStartChannel
	}
	defer stop()
	s.invocation = invocation
	nonce, err := s.read(step, "rollback-v1-request", false)
	if err != nil {
		return errStartChannel
	}
	s.authorizedAt = time.Now()
	if s.send(step, "rollback-v1-post", nonce, false) != nil {
		return errStartChannel
	}
	s.authorized.Store(true)
	return nil
}

// DialRollback waits for authorization of the startup invocation. A lost
// channel must never fall back to ordinary startup or another heartbeat.
func DialRollback(ctx context.Context, r RollbackHeartbeatRegistration, invocation string) (*RollbackAgent, error) {
	return serviceAccounts().dialRollback(ctx, r, invocation)
}

func (a startAccounts) dialRollback(ctx context.Context, r RollbackHeartbeatRegistration, invocation string) (*RollbackAgent, error) {
	w, err := newRollbackWindow(ctx, r)
	if err != nil || !ValidServiceInvocation(invocation) || os.Geteuid() != int(a.nodeUID) || os.Getegid() != int(a.nodeGID) {
		return nil, errStartChannel
	}
	step, cancel, err := w.step(ctx)
	if err != nil {
		return nil, errStartChannel
	}
	defer cancel()
	var d net.Dialer
	c, err := d.DialContext(step, "unixpacket", w.address())
	if err != nil {
		return nil, errStartChannel
	}
	conn, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, errStartChannel
	}
	s := &rollbackSession{window: w, conn: conn, accounts: a, nodePID: os.Getpid(), installerPID: publicationPeerPID(conn, a.installerUID, a.installerGID), invocation: invocation}
	defer func() {
		if !s.authorized.Load() {
			conn.Close()
		}
	}()
	stop, err := s.check(step, false)
	if err != nil {
		return nil, errStartChannel
	}
	defer stop()
	nonce := rollbackNonce()
	if s.send(step, "rollback-v1-request", nonce, false) != nil {
		return nil, errStartChannel
	}
	got, err := s.read(step, "rollback-v1-post", false)
	if err != nil || got != nonce {
		return nil, errStartChannel
	}
	s.authorized.Store(true)
	return &RollbackAgent{s}, nil
}

func rollbackNonce() string {
	var nonce [32]byte
	rand.Read(nonce[:])
	return hex.EncodeToString(nonce[:])
}

// Release requires the result of the operator's independent authenticated
// confirmation, never an agent assertion. Recheck the live service first.
// An uncertain write or missing final response must not be retried.
func (p *RollbackPeer) Release(ctx context.Context, c RollbackHeartbeatConfirmation) error {
	if p == nil || p.session == nil || !p.session.authorized.Load() || !p.session.finished.CompareAndSwap(false, true) {
		return errStartChannel
	}
	defer p.Close()
	s := p.session
	if !c.Matches(s.window.registration, s.invocation) || c.AcceptedAt.Before(s.authorizedAt) || c.AcceptedAt.After(time.Now()) {
		return errStartChannel
	}
	step, cancel, err := s.window.step(ctx)
	if err != nil {
		return errStartChannel
	}
	defer cancel()
	stop, err := s.check(step, true)
	if err != nil {
		return errStartChannel
	}
	defer stop()
	nonce := rollbackNonce()
	if s.send(step, "rollback-v1-release", nonce, true) != nil {
		return errStartChannel
	}
	got, err := s.read(step, "rollback-v1-confirmed", true)
	if err != nil || got != nonce {
		return errStartChannel
	}
	return nil
}

// AwaitRelease runs only after a matching accepted heartbeat and before
// qualification. Recheck the identity and marker absence before replying.
func (a *RollbackAgent) AwaitRelease(ctx context.Context, intact func() error) error {
	if a == nil || a.session == nil || !a.session.authorized.Load() || !a.session.finished.CompareAndSwap(false, true) {
		return errStartChannel
	}
	defer a.Close()
	s := a.session
	step, cancel, err := s.window.step(ctx)
	if err != nil || intact == nil {
		if cancel != nil {
			cancel()
		}
		return errStartChannel
	}
	defer cancel()
	stop, err := s.check(step, false)
	if err != nil {
		return errStartChannel
	}
	defer stop()
	nonce, err := s.read(step, "rollback-v1-release", true)
	if err != nil || intact() != nil {
		return errStartChannel
	}
	return s.send(step, "rollback-v1-confirmed", nonce, true)
}
