package previewgateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestAttachmentBatchRefusal(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		raw, peer := net.Pipe()
		defer peer.Close()
		calls := 0
		c := &boundedConn{Conn: raw, remaining: 1 << 20, check: func() bool { calls++; return calls == 1 }}
		defer c.Close()
		if err := peer.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		type result struct {
			data []byte
			err  error
		}
		received := make(chan result, 1)
		go func() { b, err := io.ReadAll(peer); received <- result{b, err} }()
		body := bytes.Repeat([]byte{1}, 32<<10)
		n, err := c.Write(append(body, 2))
		got := <-received
		if n != len(body) || !errors.Is(err, errUnavailable) || calls != 2 || got.err != nil || !bytes.Equal(got.data, body) {
			t.Fatalf("sent=%d err=%v checks=%d received=%d readErr=%v", n, err, calls, len(got.data), got.err)
		}
	})
	t.Run("response", func(t *testing.T) {
		raw, peer := net.Pipe()
		defer peer.Close()
		calls := 0
		c := &boundedConn{Conn: raw, remaining: 1 << 20, check: func() bool { calls++; return false }}
		defer c.Close()
		if err := peer.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		written := make(chan error, 1)
		go func() { _, err := peer.Write([]byte("unsent")); written <- err }()
		var p [6]byte
		n, err := c.Read(p[:])
		if writeErr := <-written; writeErr != nil || n != 0 || !errors.Is(err, errUnavailable) || calls != 1 || p != [6]byte{} {
			t.Fatalf("read=%d err=%v checks=%d writeErr=%v", n, err, calls, writeErr)
		}
	})
}

func TestIdleAttachmentCheckDeadline(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 8*time.Second)
	defer stop()
	g, f, host, broker := handoffGateway(t, ctx)
	node := startHandoffNode(t, ctx, broker)
	entered, resume := make(chan struct{}), make(chan struct{})
	calls := 0
	f.check = func() error {
		calls++
		if calls == 2 {
			close(entered)
			<-resume
		}
		return nil
	}
	req, cancel := context.WithCancel(ctx)
	defer cancel()
	_, finish, err := g.attach(req, cancel, admission{}, "secret-cookie", host)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	defer close(resume)
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("no idle check")
	}
	select {
	case <-node.peerClosed:
		if req.Err() == nil || ctx.Err() != nil {
			t.Fatal("unexpected cancellation")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stalled check left transport open")
	}
}

func TestReplacementCannotReleasePreviewLease(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 8*time.Second)
	defer stop()
	g, f, host, broker := handoffGateway(t, ctx)
	ownerCtx, disconnect := context.WithCancel(ctx)
	defer disconnect()
	owner := startHandoffNode(t, ownerCtx, broker)
	req, cancel := context.WithCancel(ctx)
	defer cancel()
	_, finish, err := g.attach(req, cancel, admission{}, "secret-cookie", host)
	if err != nil {
		t.Fatal(err)
	}
	disconnect()
	waitClosed(t, owner.done, "original control connection still live")
	next := startHandoffNode(t, ctx, broker)
	finish()
	select {
	case <-next.closeSeen:
		t.Fatal("replacement received an unrelated close")
	default:
	}
	if slots, users, projects := g.slots.InUse(); slots != 0 || users != 0 || projects != 0 || broker.Pending() != 0 {
		t.Fatal("local capacity retained after disconnect")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.released != 0 || f.discarded != 0 {
		t.Fatal("durable lease released without owner acknowledgement")
	}
}
