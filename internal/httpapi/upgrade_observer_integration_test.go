//go:build integration && (linux || darwin)

package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/machines"
	"golang.org/x/sys/unix"
)

func observerStreamPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	var files [2]*os.File
	for i, fd := range fds {
		unix.CloseOnExec(fd)
		files[i] = os.NewFile(uintptr(fd), "observer")
		defer files[i].Close()
	}
	var pair [2]*net.UnixConn
	for i, file := range files {
		c, err := net.FileConn(file)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		pair[i] = c.(*net.UnixConn)
	}
	return pair[0], pair[1]
}

func TestUpgradeObserverStream(t *testing.T) {
	for _, name := range []string{"success", "cancel_after_receipt", "zero_length", "oversize", "closed", "partial_header", "partial_packet", "invalid_packet", "wrong_echo", "partial_echo", "bad_receipt", "partial_receipt", "extra_after_receipt", "offer_refused", "cancel_during_offer"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			server, peer := observerStreamPair(t)
			// Bound both the initial idle read and any protocol regression.
			stop := context.AfterFunc(ctx, func() { server.Close(); peer.Close() })
			defer stop()
			o := machines.UpgradeObservation{Actor: hex32a, LoginEvent: strings.Repeat("c", 32), ObserveUntil: time.Now().UTC().Add(time.Minute), Evidence: heartbeatOfferEvidence(hex32a)}
			raw, err := o.MarshalPacket()
			if err != nil {
				t.Fatal(err)
			}
			frame := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
			frame = append(frame, raw...)
			write := func(c *net.UnixConn, b []byte) {
				t.Helper()
				if n, err := c.Write(b); err != nil || n != len(b) {
					t.Fatal("protocol write", n, err)
				}
			}
			read := func(c *net.UnixConn, n int) []byte {
				t.Helper()
				b := make([]byte, n)
				if _, err := io.ReadFull(c, b); err != nil {
					t.Fatal("protocol read", err)
				}
				return b
			}
			closeWrite := func(c *net.UnixConn) {
				t.Helper()
				if err := c.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			send := func(step context.Context) <-chan error {
				done := make(chan error, 1)
				go func() { done <- SendUpgradeObservation(step, peer, o) }()
				return done
			}
			if name == "bad_receipt" || name == "partial_receipt" {
				done := send(ctx)
				if !bytes.Equal(read(server, len(frame)), frame) {
					t.Fatal("wrong observation frame")
				}
				nonce := bytes.Repeat([]byte{7}, 32)
				write(server, nonce)
				if !bytes.Equal(read(server, 32), nonce) {
					t.Fatal("changed challenge")
				}
				digest := sha256.Sum256(raw)
				if name == "bad_receipt" {
					digest[0] ^= 1
					write(server, digest[:])
				} else {
					write(server, digest[:31])
					closeWrite(server)
				}
				if err := <-done; err == nil || ctx.Err() != nil {
					t.Fatal("invalid receipt accepted or timed out")
				}
				if n, err := server.Read(make([]byte, 1)); n != 0 || err != io.EOF {
					t.Fatal("sender retained failed stream", err)
				}
				return
			}

			offered := make(chan context.Context, 1)
			finished := make(chan struct{})
			go func() {
				defer close(finished)
				defer close(offered)
				defer server.Close()
				serveUpgradeObserver(ctx, server, func(live context.Context, got machines.UpgradeObservation) error {
					offered <- live
					if !reflect.DeepEqual(got, o) || live.Err() != nil {
						return errUpgradeReviewUnavailable
					}
					switch name {
					case "cancel_during_offer":
						<-live.Done()
						return live.Err()
					case "offer_refused":
						return errUpgradeReviewUnavailable
					}
					return nil
				})
			}()
			var live context.Context
			switch name {
			case "success", "cancel_after_receipt", "extra_after_receipt", "offer_refused", "cancel_during_offer":
				sender, abort := context.WithCancel(ctx)
				defer abort()
				done := send(sender)
				select {
				case live = <-offered:
					if live == nil {
						t.Fatal("stream ended before offer")
					}
				case <-ctx.Done():
					t.Fatal("offer timed out")
				}
				if name == "cancel_during_offer" {
					abort()
				}
				sendErr := <-done
				if name == "offer_refused" || name == "cancel_during_offer" {
					if sendErr == nil {
						t.Fatal("unexpected observation receipt")
					}
					break
				}
				if sendErr != nil || live.Err() != nil {
					t.Fatal("receipt did not preserve observation", sendErr)
				}
				if name == "cancel_after_receipt" {
					abort()
				} else if name == "extra_after_receipt" {
					write(peer, []byte{1})
				} else {
					closeWrite(peer)
				}
			case "closed":
				peer.Close()
			case "zero_length":
				write(peer, make([]byte, 4))
			case "oversize":
				write(peer, binary.BigEndian.AppendUint32(nil, machines.UpgradeObservationLimit+1))
			case "partial_header":
				write(peer, frame[:2])
				closeWrite(peer)
			case "partial_packet":
				write(peer, frame[:len(frame)-1])
				closeWrite(peer)
			case "invalid_packet":
				frame[4] = '!'
				write(peer, frame)
			case "wrong_echo", "partial_echo":
				write(peer, frame)
				echo := read(peer, 32)
				if name == "wrong_echo" {
					echo[0] ^= 1
					write(peer, echo)
				} else {
					write(peer, echo[:31])
					closeWrite(peer)
				}
			}
			select {
			case <-finished:
			case <-ctx.Done():
				t.Fatal("stream did not terminate")
			}
			if ctx.Err() != nil || len(offered) != 0 || live != nil && live.Err() == nil {
				t.Fatal("late or unexpected offer, or observation outlived stream")
			}
		})
	}
}
