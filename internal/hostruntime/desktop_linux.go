//go:build linux

package hostruntime

import (
	"bufio"
	"context"
	"net"
	"strconv"
	"strings"
	"time"
)

type desktopBufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *desktopBufferedConn) Read(b []byte) (int, error) { return c.reader.Read(b) }
func (s *persistentSession) DesktopDial(ctx context.Context) (net.Conn, error) {
	c, e := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "unix", s.vsock)
	if e != nil {
		return nil, e
	}
	ok := false
	defer func() {
		if !ok {
			c.Close()
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	if d, yes := ctx.Deadline(); yes && d.Before(deadline) {
		deadline = d
	}
	c.SetDeadline(deadline)
	if _, e = c.Write([]byte("CONNECT 1025\n")); e != nil {
		return nil, e
	}
	r := bufio.NewReaderSize(c, 64)
	line, e := r.ReadSlice('\n')
	if e != nil || len(line) > 64 {
		return nil, ErrRecoveryRequired
	}
	text := strings.TrimSuffix(string(line), "\n")
	port, e := strconv.ParseUint(strings.TrimPrefix(text, "OK "), 10, 32)
	if e != nil || port == 0 || text != "OK "+strconv.FormatUint(port, 10) {
		return nil, ErrRecoveryRequired
	}
	ok = true
	return &desktopBufferedConn{c, r}, nil
}
