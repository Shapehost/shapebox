//go:build linux

package hostruntime

import (
	"context"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPreviewTransportFixedPortAndBufferedBytes(t *testing.T) {
	for _, response := range []string{"OK 1027\nGET", "OK 001027\n", strings.Repeat("x", 65) + "\n"} {
		t.Run(response[:min(8, len(response))], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "socket")
			l, e := net.Listen("unix", path)
			if e != nil {
				t.Fatal(e)
			}
			defer l.Close()
			done := make(chan error, 1)
			go func() {
				c, e := l.Accept()
				if e != nil {
					done <- e
					return
				}
				defer c.Close()
				var request [len("CONNECT 1027\n")]byte
				_, e = io.ReadFull(c, request[:])
				if e == nil && string(request[:]) != "CONNECT 1027\n" {
					e = ErrInvalid
				}
				if e == nil {
					_, e = c.Write([]byte(response))
				}
				done <- e
			}()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			s := &persistentSession{vsock: path}
			c, e := s.PreviewDial(ctx)
			if response == "OK 1027\nGET" {
				if e != nil {
					t.Fatal(e)
				}
				defer c.Close()
				var b [3]byte
				if _, e = io.ReadFull(c, b[:]); e != nil || string(b[:]) != "GET" {
					t.Fatal("buffered data lost", e)
				}
			} else if e == nil {
				c.Close()
				t.Fatal("invalid connector accepted")
			}
			if serverErr := <-done; serverErr != nil {
				t.Fatal("fake connector failed", serverErr)
			}
		})
	}
}
