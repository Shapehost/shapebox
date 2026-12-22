package previewgateway

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/previeworigin"
)

func TestPublicationCutoff(t *testing.T) {
	for _, mode := range []string{"publication", "gateway", "close"} {
		t.Run(mode, func(t *testing.T) {
			raw, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			gateway, stop := context.WithCancel(t.Context())
			defer stop()
			l := newPublicationListener(ctx, gateway, raw, time.Now().Add(time.Minute))
			defer l.Close()
			var held []net.Conn
			for i := range 4 {
				client, err := net.DialTimeout("tcp", raw.Addr().String(), time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer client.Close()
				conn, err := l.Accept()
				if err != nil {
					t.Fatal(err)
				}
				if i == 0 {
					conn.Close()
					continue
				}
				if err := conn.SetDeadline(time.Time{}); err != nil {
					t.Fatal(err)
				}
				held = append(held, client)
			}
			l.mu.Lock()
			n := len(l.active)
			l.mu.Unlock()
			if n != len(held) {
				t.Fatal("closed connection retained", n)
			}
			switch mode {
			case "publication":
				cancel()
			case "gateway":
				stop()
			case "close":
				if err := l.Close(); err != nil {
					t.Fatal(err)
				}
			}
			for _, client := range held {
				if err := client.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err := client.Read(make([]byte, 1)); err == nil || errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("client still live", err)
				} else if e, ok := err.(net.Error); ok && e.Timeout() {
					t.Fatal(err)
				}
			}
			if conn, err := l.Accept(); !errors.Is(err, net.ErrClosed) || conn != nil {
				t.Fatal("accepted after cutoff", err)
			}
		})
	}
}

func TestCustomerListenerFailureRetainsCallerSocket(t *testing.T) {
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	if l, err := new(Gateway).CustomerListener(t.Context(), raw, previeworigin.CustomerCertificates{}); err == nil || l != nil {
		t.Fatal("accepted missing authority")
	}
	conn, err := net.DialTimeout("tcp", raw.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}
