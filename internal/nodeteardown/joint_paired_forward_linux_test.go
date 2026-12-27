//go:build integration

package nodeteardown

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodeclient"
	"github.com/shapehost/shapebox/internal/teardownproof"
	"github.com/shapehost/shapebox/internal/teardownproof/jointtest"
	"golang.org/x/sys/unix"
)

// The hostruntime fixture collects stdout through an os/exec pipe. Reopen
// only that pipe with separate status flags so large TLS frames can time
// out without changing the test runner's stdout.
func jointServiceWriter(t *testing.T, deadline time.Time) *os.File {
	t.Helper()
	original, err := os.Stdout.Stat()
	if err != nil || original.Mode()&os.ModeNamedPipe == 0 {
		t.Fatal("expected joint service output pipe")
	}
	out, err := os.OpenFile("/proc/self/fd/1", os.O_WRONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := out.Stat()
	if err != nil || !os.SameFile(original, opened) ||
		out.SetWriteDeadline(deadline) != nil {
		out.Close()
		t.Fatal("unbounded or changed joint service output pipe")
	}
	return out
}

// The service UID owns the installed TLS client. Only the SQL process
// terminates TLS. The DATA owner forwards opaque bytes in bounded turns.
func (r *jointFreshReview) forwardPairedTLS(t *testing.T, ctx context.Context, installed *jointStatePair, cfg nodeclient.Config, state, ca *os.File, local teardownproof.PairedChallenge, raw []byte) []byte {
	t.Helper()
	outer, ok := ctx.Deadline()
	address, err := netip.ParseAddrPort(strings.TrimPrefix(cfg.ServerURL, "https://"))
	if !ok || r.replies == nil || r.output == nil || err != nil || !address.Addr().IsLoopback() ||
		address.Port() == 0 || cfg.ServerURL != "https://"+address.String() || cfg.ExpectedNodeID != r.client.NodeID {
		t.Fatal("invalid direct service transport")
	}
	if _, err := local.Match(raw); err != nil {
		t.Fatal("wrong direct service challenge")
	}
	step, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	end, _ := step.Deadline()
	if r.replies.SetReadDeadline(end) != nil || r.output.SetWriteDeadline(end) != nil {
		t.Fatal("unbounded direct service pipes")
	}
	check := func() {
		t.Helper()
		r.locked()
		installed.verify(t)
		if step.Err() != nil || !time.Now().Before(end) {
			t.Fatal("late direct service exchange")
		}
	}
	check()
	listener, err := net.ListenTCP("tcp", net.TCPAddrFromAddrPort(address))
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if listener.Addr().String() != address.String() || listener.SetDeadline(end) != nil {
		t.Fatal("unexpected direct service listener")
	}
	finish, exited, stop := startPairedWorker(t, step, cfg, state, ca, raw)
	defer stop()
	go func() {
		select {
		case <-exited:
		case <-step.Done():
		}
		listener.Close()
	}()
	socket, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal("direct service connection failed", err)
	}
	defer socket.Close()
	listener.Close()
	if !socket.RemoteAddr().(*net.TCPAddr).IP.IsLoopback() || socket.SetDeadline(end) != nil {
		t.Fatal("invalid direct service peer")
	}
	const (
		poll  = 5 * time.Millisecond
		limit = 256 << 10
	)
	var buf [16384]byte
	var sent, received int
	var eof, closed bool
	for range 4096 {
		check()
		var frame jointtest.ServiceFrame
		if eof {
			// A complete HTTP reply may let the worker close first. Keep
			// draining the server until it reports the end of TLS output.
			select {
			case <-time.After(poll):
			case <-step.Done():
				t.Fatal("direct service drain timed out")
			}
		} else {
			until := time.Now().Add(poll)
			if end.Before(until) {
				until = end
			}
			if err := socket.SetReadDeadline(until); err != nil {
				t.Fatal(err)
			}
			n, err := socket.Read(buf[:])
			if errors.Is(err, unix.ECONNRESET) {
				eof, closed = true, true
			} else if errors.Is(err, io.EOF) {
				eof = true
			} else if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("reading service TLS", err)
			}
			sent += n
			if sent > limit {
				t.Fatal("service TLS input limit")
			}
			frame.Data = buf[:n]
		}
		check()
		r.send(frame)
		var reply jointtest.ServiceFrame
		r.receive(&reply)
		check()
		received += len(reply.Data)
		if len(reply.Data) > len(buf) || received > limit || reply.Done && len(reply.Data) != 0 {
			t.Fatal("invalid service TLS output")
		}
		if reply.Done {
			if sent == 0 || received == 0 || socket.Close() != nil {
				t.Fatal("incomplete service TLS exchange")
			}
			got := finish()
			check()
			if !ed25519.Verify(r.refresh.key, raw, got) {
				t.Fatal("unverified direct service response")
			}
			r.send(jointtest.ServiceFrame{Done: true, Data: got})
			check()
			if r.replies.SetReadDeadline(outer) != nil || r.output.SetWriteDeadline(outer) != nil {
				t.Fatal("restoring service pipe deadlines")
			}
			return got
		}
		if len(reply.Data) != 0 && !closed {
			n, err := socket.Write(reply.Data)
			if errors.Is(err, unix.EPIPE) || errors.Is(err, unix.ECONNRESET) {
				// The worker may have consumed the full signature before
				// the last close_notify. Still require its verified result.
				eof, closed = true, true
			} else if err != nil || n != len(reply.Data) {
				t.Fatal("writing service TLS", err)
			}
		}
	}
	t.Fatal("direct service round limit")
	return nil
}
