package upgradegrant

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

var errStartChannel = errors.New("upgrade start channel unavailable")

type startAccounts struct{ installerUID, installerGID, nodeUID, nodeGID uint32 }

func serviceAccounts() startAccounts { return startAccounts{0, 0, 61002, 61002} }

// The abstract name is public. It selects a rendezvous in the host network
// namespace, never a credential. Both roles check kernel peer credentials.
func startAddress(p Pending) string {
	return fmt.Sprintf("@shapebox-start-v1-%x", sha256.Sum256([]byte(p.Authorization+":"+p.Plan)))
}

// StartChannel owns the single connection attempt. Even an unexpected
// peer consumes the listener. The caller must not reopen it on failure.
type StartChannel struct {
	listener  *net.UnixListener
	accounts  startAccounts
	taken     atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

func ListenStart(ctx context.Context, p Pending) (*StartChannel, error) {
	return serviceAccounts().listen(ctx, p)
}

func (a startAccounts) listen(ctx context.Context, p Pending) (*StartChannel, error) {
	if ctx == nil || ctx.Err() != nil || !p.Valid() || os.Geteuid() != int(a.installerUID) || os.Getegid() != int(a.installerGID) {
		return nil, errStartChannel
	}
	l, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: startAddress(p), Net: "unixpacket"})
	if err != nil {
		return nil, errStartChannel
	}
	l.SetUnlinkOnClose(false)
	if ctx.Err() != nil {
		l.Close()
		return nil, errStartChannel
	}
	return &StartChannel{listener: l, accounts: a}, nil
}

func (s *StartChannel) Close() error {
	if s == nil || s.listener == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		if s.listener.Close() != nil {
			s.closeErr = errStartChannel
		}
	})
	return s.closeErr
}

func startContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if ctx != nil && ctx.Err() == nil {
		if _, ok := ctx.Deadline(); ok {
			step, cancel := context.WithTimeout(ctx, 180*time.Second)
			return step, cancel, nil
		}
	}
	return nil, nil, errStartChannel
}

// Accept releases the address before handing the connected descriptor to
// the installer. Compare the PID to the live invocation before SendStart.
func (s *StartChannel) Accept(ctx context.Context) (*net.UnixConn, int, error) {
	if s == nil || s.listener == nil || !s.taken.CompareAndSwap(false, true) {
		return nil, 0, errStartChannel
	}
	defer s.Close()
	step, cancel, err := startContext(ctx)
	if err != nil {
		return nil, 0, err
	}
	defer cancel()
	stop := context.AfterFunc(step, func() { s.Close() })
	defer stop()
	conn, err := s.listener.AcceptUnix()
	if err != nil {
		return nil, 0, errStartChannel
	}
	pid := publicationPeerPID(conn, s.accounts.nodeUID, s.accounts.nodeGID)
	if s.Close() != nil || pid <= 1 || step.Err() != nil {
		conn.Close()
		return nil, 0, errStartChannel
	}
	return conn, pid, nil
}

type startPacket struct {
	Version  int          `json:"version"`
	PID      int          `json:"pid"`
	Expected HeartbeatAck `json:"expected"`
}

// SendStart transmits one grant after durable node_started and live
// process verification. Keep the read direction for ReceivePublication.
func SendStart(ctx context.Context, conn *net.UnixConn, pid int, ack HeartbeatAck) error {
	return serviceAccounts().send(ctx, conn, pid, ack)
}

func (a startAccounts) send(ctx context.Context, conn *net.UnixConn, pid int, ack HeartbeatAck) error {
	if !ack.Valid() || os.Geteuid() != int(a.installerUID) || os.Getegid() != int(a.installerGID) {
		return errStartChannel
	}
	peer, stop, err := publicationPeer(ctx, conn, a.nodeUID, a.nodeGID)
	if err != nil {
		return errStartChannel
	}
	defer stop()
	if peer != pid || conn.LocalAddr() == nil || conn.LocalAddr().String() != startAddress(ack.Pending) {
		return errStartChannel
	}
	raw, err := json.Marshal(startPacket{1, pid, ack})
	if err != nil || len(raw) > publicationLimit || ctx.Err() != nil {
		return errStartChannel
	}
	n, err := conn.Write(raw)
	if err != nil || n != len(raw) || conn.CloseWrite() != nil || ctx.Err() != nil {
		return errStartChannel
	}
	return nil
}

// DialStart returns the same connected socket for publication. The node
// must compare the expected invocation, identity, generation and sequence
// locally before posting. Neither endpoint may delegate the descriptor.
func DialStart(ctx context.Context, p Pending) (*net.UnixConn, HeartbeatAck, error) {
	return serviceAccounts().dial(ctx, p)
}

func (a startAccounts) dial(ctx context.Context, p Pending) (*net.UnixConn, HeartbeatAck, error) {
	step, cancel, err := startContext(ctx)
	if err != nil {
		return nil, HeartbeatAck{}, err
	}
	defer cancel()
	if !p.Valid() || os.Geteuid() != int(a.nodeUID) || os.Getegid() != int(a.nodeGID) {
		return nil, HeartbeatAck{}, errStartChannel
	}
	var d net.Dialer
	c, err := d.DialContext(step, "unixpacket", startAddress(p))
	if err != nil {
		return nil, HeartbeatAck{}, errStartChannel
	}
	conn, ok := c.(*net.UnixConn)
	if !ok {
		c.Close()
		return nil, HeartbeatAck{}, errStartChannel
	}
	ack, err := a.read(step, conn, p)
	if err != nil || step.Err() != nil {
		conn.Close()
		return nil, HeartbeatAck{}, errStartChannel
	}
	return conn, ack, nil
}

func (a startAccounts) read(ctx context.Context, conn *net.UnixConn, p Pending) (HeartbeatAck, error) {
	_, stop, err := publicationPeer(ctx, conn, a.installerUID, a.installerGID)
	if err != nil {
		return HeartbeatAck{}, errStartChannel
	}
	defer stop()
	var raw [publicationLimit + 1]byte
	n, err := conn.Read(raw[:])
	var packet startPacket
	if err != nil || n == 0 || n > publicationLimit || json.Unmarshal(raw[:n], &packet) != nil || packet.Version != 1 || packet.PID != os.Getpid() || !packet.Expected.Valid() || packet.Expected.Pending != p {
		return HeartbeatAck{}, errStartChannel
	}
	canonical, err := json.Marshal(packet)
	if err != nil || !bytes.Equal(canonical, raw[:n]) {
		return HeartbeatAck{}, errStartChannel
	}
	if n, err := conn.Read(raw[:]); n != 0 || err != io.EOF || ctx.Err() != nil {
		return HeartbeatAck{}, errStartChannel
	}
	return packet.Expected, nil
}
