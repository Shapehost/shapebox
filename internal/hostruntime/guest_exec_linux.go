//go:build linux

package hostruntime

import (
	"bufio"
	"context"
	"github.com/shapehost/shapebox/internal/guestprotocol"
	"net"
	"strconv"
	"strings"
)

// The socket path comes solely from the owned live persistentSession. This
// method runs while the manager's execution activity fence protects that owner.
func (s *persistentSession) Exec(ctx context.Context, request guestprotocol.Request) (guestprotocol.Response, error) {
	result, e := s.Call(ctx, request)
	if e != nil {
		return result, e
	}
	if result.Version != 1 || result.ID != request.ID || result.Error != "" {
		return result, ErrRecoveryRequired
	}
	return result, nil
}

// Call exchanges exactly one frame. Any decoded response, including a guest
// error response, is returned without error for the caller to classify.
func (s *persistentSession) Call(ctx context.Context, request guestprotocol.Request) (guestprotocol.Response, error) {
	var result guestprotocol.Response
	conn, e := (&net.Dialer{}).DialContext(ctx, "unix", s.vsock)
	if e != nil {
		return result, e
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok {
		return result, ErrInvalid
	}
	if e = conn.SetDeadline(deadline); e != nil {
		return result, e
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if _, e = conn.Write([]byte("CONNECT 1024\n")); e != nil {
		return result, e
	}
	reader := bufio.NewReaderSize(conn, 64)
	line, e := reader.ReadSlice('\n')
	if e != nil || len(line) > 64 {
		return result, ErrRecoveryRequired
	}
	raw := strings.TrimSuffix(string(line), "\n")
	portText := strings.TrimPrefix(raw, "OK ")
	port, e := strconv.ParseUint(portText, 10, 32)
	if e != nil || port == 0 || raw != "OK "+strconv.FormatUint(port, 10) {
		return result, ErrRecoveryRequired
	}
	if e = guestprotocol.WriteFrame(conn, request); e != nil {
		return result, e
	}
	if e = guestprotocol.ReadFrame(reader, &result); e != nil {
		return result, e
	}
	return result, nil
}
