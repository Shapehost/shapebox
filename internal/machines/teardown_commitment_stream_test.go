//go:build unix

package machines

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestTeardownCommitmentStream(t *testing.T) {
	c := teardownCommitment{Actor: "admin", Key: [32]byte{1}, Digest: strings.Repeat("a", 64)}
	for _, mode := range []string{"ok", "actor", "key", "refuse", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			client, server := coldStreamPair(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			actor, key := c.Actor, c.Key
			if mode == "actor" {
				actor = "other"
			}
			if mode == "key" {
				key[0]++
			}
			done := make(chan error, 1)
			var saved teardownCommitment
			go func() {
				done <- receiveTeardownCommitment(ctx, server, actor, key, func(_ context.Context, v teardownCommitment) error {
					if mode == "refuse" {
						return ErrConflict
					}
					if mode == "cancel" {
						cancel()
						return nil
					}
					saved = v
					return nil
				})
			}()
			got, err := sendTeardownCommitment(ctx, client, c)
			received := <-done
			if mode == "ok" {
				if err != nil || received != nil || got != c || saved != c {
					t.Fatal("commitment lost")
				}
			} else if err == nil || received == nil || got != (teardownCommitment{}) || saved != (teardownCommitment{}) {
				t.Fatal("accepted invalid delivery")
			}
		})
	}
	for _, mode := range []string{"reflected", "wrong_nonce", "short", "extra", "missing_eof"} {
		t.Run(mode, func(t *testing.T) {
			client, server := coldStreamPair(t)
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				raw, err := io.ReadAll(server)
				if err != nil || len(raw) <= len(commitmentRequest) {
					done <- ErrConflict
					return
				}
				reply := append([]byte(commitmentReceipt), raw[len(commitmentRequest):]...)
				switch mode {
				case "reflected":
					reply = raw
				case "wrong_nonce":
					reply[len(commitmentReceipt)] ^= 1
				case "short":
					reply = reply[:len(reply)-1]
				case "extra":
					reply = append(reply, 0)
				}
				_, err = server.Write(reply)
				if mode != "missing_eof" {
					server.Close()
				}
				done <- err
			}()
			got, err := sendTeardownCommitment(ctx, client, c)
			if writeErr := <-done; writeErr != nil || err == nil || got != (teardownCommitment{}) {
				t.Fatal("invalid acknowledgement test", writeErr, err)
			}
		})
	}
}
