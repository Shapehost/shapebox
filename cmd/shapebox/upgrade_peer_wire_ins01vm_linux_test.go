//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const ins01WireLimit = 256 << 10

// All frames carry fixed structs, with strict bounds before allocation.
// Never format a peer input, endpoint error or malformed frame.
func ins01Send(w io.Writer, value any) error {
	body, err := json.Marshal(value)
	if err != nil || len(body) == 0 || len(body) > ins01WireLimit {
		return errINS01Peer
	}
	defer clear(body)
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(body)))
	if n, err := w.Write(size[:]); err != nil || n != len(size) {
		return errINS01Peer
	}
	if n, err := w.Write(body); err != nil || n != len(body) {
		return errINS01Peer
	}
	return nil
}

func ins01Receive(r io.Reader, dst any) error {
	var size [4]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return errINS01Peer
	}
	n := binary.BigEndian.Uint32(size[:])
	if n == 0 || n > ins01WireLimit {
		return errINS01Peer
	}
	raw := make([]byte, n)
	defer clear(raw)
	if _, err := io.ReadFull(r, raw); err != nil || json.Unmarshal(raw, dst) != nil {
		return errINS01Peer
	}
	body, err := json.Marshal(dst)
	defer clear(body)
	if err != nil || !bytes.Equal(body, raw) {
		return errINS01Peer
	}
	return nil
}

func ins01ReviewDevice() string { return ins01ApprovalDevice(false) }

func ins01ApprovalDevice(coordinate bool) string {
	name, variable := "sb.review", "SB_INS01_REVIEW_SERIAL"
	if coordinate {
		name, variable = "sb.coordinate", "SB_INS01_COORDINATE_SERIAL"
	}
	path := "/dev/virtio-ports/" + name
	if os.Getenv(variable) != path {
		return ""
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil || !regexp.MustCompile("^/dev/vport[0-9]+p[0-9]+$").MatchString(target) {
		return ""
	}
	raw, err := os.ReadFile("/sys/class/virtio-ports/" + filepath.Base(target) + "/name")
	if err != nil || string(raw) != name+"\n" {
		return ""
	}
	return target
}

// The installed guest sends the independent CP supervisor's digest.
// Only the operator reads the distinct approval on its own review port.
func ins01Gate(ctx context.Context, side, local string, review bool) (string, error) {
	if side != ins01Installed && side != ins01Operator || !ins01ExpectedPin(local) {
		return "", errINS01Peer
	}
	path := os.Getenv("SB_INS01_CA_SERIAL")
	want := "/dev/ttyS3"
	if side == ins01Operator {
		want = "/dev/ttyS2"
	}
	if review {
		path = ins01ReviewDevice()
	} else if path != want {
		return "", errINS01Peer
	}
	return ins01ExchangePin(ctx, side, local, path, review)
}

// The second approval is independent of the login channel. Neither party
// may authorize the live registration with its earlier login digest.
func (l *ins01Link) approveReview(ctx context.Context, digest string) error {
	if l == nil || !l.issued.Load() || l.local == nil || l.local.root == nil || l.peer == nil || l.peer.root == nil ||
		!ins01ExpectedPin(digest) || digest == l.local.public.Pair || digest == l.loginReview(os.Getenv("SB_INS01_TEST_SHA256")) ||
		os.Getenv("SB_INS01_ACTION") != ins01LaunchAction {
		return errINS01Peer
	}
	path, login := ins01ApprovalDevice(true), ins01ReviewDevice()
	if path == "" || login == "" || login == path {
		return errINS01Peer
	}
	_, err := ins01ExchangePin(ctx, l.local.public.Side, digest, path, true)
	return err
}

func ins01ExchangePin(ctx context.Context, side, local, path string, review bool) (string, error) {
	if ctx == nil || side != ins01Installed && side != ins01Operator || !ins01ExpectedPin(local) {
		return "", errINS01Peer
	}
	until, ok := ctx.Deadline()
	if path == "" || !ok || ctx.Err() != nil {
		return "", errINS01Peer
	}
	fd, err := unix.Open(path, unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NOCTTY|unix.O_RDWR|unix.O_NONBLOCK, 0)
	if err != nil {
		return "", errINS01Peer
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR || st.Uid != 0 || f.SetDeadline(until) != nil {
		return "", errINS01Peer
	}
	stop := context.AfterFunc(ctx, func() { _ = f.SetDeadline(time.Now()) })
	defer stop()
	if n, err := f.WriteString(local); err != nil || n != 64 || ctx.Err() != nil {
		return "", errINS01Peer
	}
	if review && side == ins01Installed {
		return local, nil
	}
	var pin [64]byte
	if _, err := io.ReadFull(f, pin[:]); err != nil || ctx.Err() != nil {
		return "", errINS01Peer
	}
	poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	remote := string(pin[:])
	if _, err := ins01PeerPoll(poll, unix.Poll); err != nil || ctx.Err() != nil || poll[0].Revents&(unix.POLLIN|unix.POLLERR|unix.POLLNVAL) != 0 ||
		!ins01ExpectedPin(remote) || (remote == local) != review {
		return "", errINS01Peer
	}
	return remote, nil
}

type ins01Link struct {
	local    *ins01Peer
	peer     *ins01Remote
	channel  *tls.Conn
	report   *net.UnixConn
	readback *net.UnixConn
	public   ins01Public
	issued   atomic.Bool
}

func (l *ins01Link) close() {
	l.channel.Close()
	l.local.close()
}

func (l *ins01Link) handshake(ctx context.Context, c net.Conn, role ins01Role) (*tls.Conn, error) {
	if role != ins01Setup && role != ins01Dashboard || l.peer.pins[role] == ([32]byte{}) {
		return nil, errINS01Peer
	}
	protocol := "shapebox-ins01-" + role.name() + "/v1"
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{protocol}, SessionTicketsDisabled: true,
		Certificates: []tls.Certificate{l.local.ids[role]},
		VerifyConnection: func(s tls.ConnectionState) error {
			if s.NegotiatedProtocol != protocol || len(s.PeerCertificates) != 1 || sha256.Sum256(s.PeerCertificates[0].Raw) != l.peer.pins[role] {
				return errINS01Peer
			}
			return nil
		},
	}
	var conn *tls.Conn
	if l.local.public.Side == role.server() {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = l.peer.roots()
		conn = tls.Server(c, cfg)
	} else {
		cfg.RootCAs = l.peer.roots()
		cfg.ServerName = role.name()
		conn = tls.Client(c, cfg)
	}
	if conn.HandshakeContext(ctx) != nil {
		return nil, errINS01Peer
	}
	return conn, nil
}

func ins01SetupLink(ctx context.Context, c net.Conn, local *ins01Peer, pin string) (*ins01Link, error) {
	until, ok := ctx.Deadline()
	if !ok || ctx.Err() != nil || c.SetDeadline(until) != nil {
		return nil, errINS01Peer
	}
	var other ins01Public
	if local.public.Side == ins01Operator {
		if ins01Send(c, local.public) != nil || ins01Receive(c, &other) != nil {
			return nil, errINS01Peer
		}
	} else if ins01Receive(c, &other) != nil || ins01Send(c, local.public) != nil {
		return nil, errINS01Peer
	}
	peer, err := local.verify(other, pin)
	if err != nil {
		return nil, errINS01Peer
	}
	l := &ins01Link{local: local, peer: peer, public: other}
	l.channel, err = l.handshake(ctx, c, ins01Setup)
	if err != nil {
		return nil, errINS01Peer
	}
	return l, nil
}

// Listen before releasing the CA pin, so the client never has to retry.
func ins01OpenLink(ctx context.Context, side, pair string) (*ins01Link, error) {
	local, err := newINS01Peer(side, pair)
	if err != nil {
		return nil, errINS01Peer
	}
	var c net.Conn
	done := false
	defer func() {
		if !done {
			if c != nil {
				c.Close()
			}
			local.close()
		}
	}()
	var listener *net.TCPListener
	if side == ins01Installed {
		listener, err = ins01Listen(ctx, ins01Setup)
		if err != nil {
			return nil, errINS01Peer
		}
		defer listener.Close()
	}
	pin, err := ins01Gate(ctx, side, ins01Digest(local.public.Root), false)
	if err != nil {
		return nil, errINS01Peer
	}
	step, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if listener != nil {
		until, _ := step.Deadline()
		if listener.SetDeadline(until) != nil {
			return nil, errINS01Peer
		}
		c, err = listener.Accept()
	} else {
		c, err = (&net.Dialer{}).DialContext(step, "tcp4", ins01Setup.address())
	}
	if err != nil || !ins01PrivatePair(c, side) {
		return nil, errINS01Peer
	}
	link, err := ins01SetupLink(step, c, local, pin)
	until, ok := ctx.Deadline()
	if err != nil || !ok || ctx.Err() != nil || c.SetDeadline(until) != nil {
		return nil, errINS01Peer
	}
	done = true
	return link, nil
}

func ins01PrivatePair(conn net.Conn, side string) bool {
	a, ok := conn.LocalAddr().(*net.TCPAddr)
	b, peer := conn.RemoteAddr().(*net.TCPAddr)
	return ok && peer && a.IP.String() == side &&
		(side == ins01Installed && b.IP.String() == ins01Operator || side == ins01Operator && b.IP.String() == ins01Installed)
}

func ins01Listen(ctx context.Context, r ins01Role) (*net.TCPListener, error) {
	if r < 0 || r >= ins01RoleCount {
		return nil, errINS01Peer
	}
	addr, err := net.ResolveTCPAddr("tcp4", r.address())
	if err != nil || ctx.Err() != nil {
		return nil, errINS01Peer
	}
	l, err := net.ListenTCP("tcp4", addr)
	if err != nil {
		return nil, errINS01Peer
	}
	until, ok := ctx.Deadline()
	if !ok || l.SetDeadline(until) != nil {
		l.Close()
		return nil, errINS01Peer
	}
	return l, nil
}
