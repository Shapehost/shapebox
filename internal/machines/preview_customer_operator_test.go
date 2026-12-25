//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCustomerOperator(t *testing.T) {
	// Keep the address short enough for Darwin's sockaddr_un.
	dir, err := os.MkdirTemp("", "op-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(root, "s")
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	decision := customerApproval{
		Installation: [32]byte{1}, Assignment: [32]byte{2}, Receipt: [32]byte{3},
		Project: strings.Repeat("a", 32), BindingID: strings.Repeat("b", 32),
		Generation: 7, InvalidThrough: 4,
	}
	nonce := [32]byte{5}
	query := append([]byte("shapebox/customer-preview-query/v1\x00"), nonce[:]...)
	for _, name := range []string{"valid", "invalid signature", "wrong response domain", "wrong nonce", "short", "trailing",
		"invalid floor", "floor rollback", "cancelled", "cancelled after frame", "stalled"} {
		t.Run(name, func(t *testing.T) {
			op := CustomerPreviewOperator{Key: [32]byte(public), MinimumInvalidThrough: decision.InvalidThrough, Socket: socket}
			n := nonce
			if name == "wrong nonce" {
				n[0]++
			}
			if name == "floor rollback" {
				op.MinimumInvalidThrough++
			}
			msg, err := decision.message(n)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "wrong response domain":
				// Keep the frame length and sign the altered domain with the trusted key.
				msg[0] ^= 1
			case "invalid floor":
				// A correctly signed response cannot approve an invalidated generation.
				copy(msg[len(msg)-8:], msg[len(msg)-16:len(msg)-8])
			}
			sig := ed25519.Sign(private, msg)
			reply := append(msg, sig...)
			switch name {
			case "invalid signature":
				reply[len(reply)-1] ^= 1
			case "short":
				reply = reply[:len(reply)-1]
			case "trailing":
				reply = append(reply, 0)
			}
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			if err := os.Chmod(socket, 0600); err != nil {
				t.Fatal(err)
			}
			timeout := 2 * time.Second
			if name == "stalled" {
				timeout = 500 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			release, done := make(chan struct{}), make(chan struct{})
			go func() {
				defer close(done)
				conn, err := listener.AcceptUnix()
				if err != nil {
					t.Error("accept", err)
					return
				}
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Error(err)
					return
				}
				// Read through the client's write-side EOF before answering.
				request, err := io.ReadAll(io.LimitReader(conn, int64(len(query)+1)))
				if err != nil || !bytes.Equal(request, query) {
					t.Error("unexpected operator query or missing EOF", err)
					return
				}
				if name != "cancelled" {
					if n, err := conn.Write(reply); err != nil || n != len(reply) {
						t.Error("operator reply", n, err)
						return
					}
				}
				// A complete, signed response still requires EOF. Hold the socket
				// open until fetch returns or the outer test bound is exceeded.
				if name == "cancelled" || name == "cancelled after frame" || name == "stalled" {
					bound := 3 * time.Second
					if name != "stalled" {
						// Cancellation must interrupt the read before the request deadline.
						cancel()
						bound = time.Second
					}
					select {
					case <-release:
					case <-time.After(bound):
						t.Error("fetch ignored cancellation or deadline")
					}
				}
			}()
			got, signature, err := op.fetch(ctx, nonce)
			close(release)
			listener.Close()
			<-done
			if name == "cancelled after frame" && ctx.Err() != context.Canceled {
				t.Fatal("expected explicit cancellation before the deadline", ctx.Err())
			}
			if name == "valid" {
				if err != nil || got != decision || !bytes.Equal(signature, sig) {
					t.Fatal("valid operator response", err)
				}
				return
			}
			if !errors.Is(err, ErrConflict) || got != (customerApproval{}) || signature != nil {
				t.Fatal("invalid operator response yielded authority", err)
			}
		})
	}
}
