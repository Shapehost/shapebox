//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func assignmentSocketPath(t *testing.T) string {
	t.Helper()
	// Avoid t.TempDir's test name prefix on platforms with short socket paths.
	dir, err := os.MkdirTemp("", "ac-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	path, err := filepath.Abs(filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	if len(path) > 103 {
		t.Fatal("custody socket needs a shorter temporary directory")
	}
	return path
}

func TestAssignmentCustodySocket(t *testing.T) {
	path := assignmentSocketPath(t)
	pub, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(private)
	key := [32]byte(pub)
	proof, err := assignmentAnchorFixture(t).custodyProof(key)
	if err != nil {
		t.Fatal(err)
	}
	auth := assignmentCustodyAuthority{Key: key, Installation: proof.Installation, Challenge: proof.Challenge,
		Fetch: assignmentCustodySocket(path).fetch}
	for _, name := range []string{"invalid path", "extra bytes", "noncanonical", "short signature", "oversize",
		"partial cancel", "missing EOF deadline", "transport cap", "invalid signature", "fresh after failure"} {
		t.Run(name, func(t *testing.T) {
			l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			nonce := [32]byte{1, 2, 3, 4, 5}
			if name == "invalid path" {
				// This spelling still reaches the listener if silently cleaned.
				bad := assignmentCustodySocket(filepath.Dir(path) + "/./s")
				if p, sig, err := bad.fetch(t.Context(), nonce); err != ErrConflict || p != (assignmentCustodyProof{}) || sig != nil {
					t.Fatal("unclean socket path accepted", err)
				}
				if err := l.SetDeadline(time.Now().Add(50 * time.Millisecond)); err != nil {
					t.Fatal(err)
				}
				if c, err := l.AcceptUnix(); err == nil {
					c.Close()
					t.Fatal("contacted custodian using unclean path")
				} else if !os.IsTimeout(err) {
					t.Fatal(err)
				}
				return
			}
			var prior [32]byte
			exchange := func(mode string) {
				t.Helper()
				timeout := 5 * time.Second
				if mode == "missing EOF deadline" {
					timeout = 500 * time.Millisecond
				}
				ctx, cancel := context.WithTimeout(t.Context(), timeout)
				defer cancel()
				var got assignmentCustodyProof
				var signature []byte
				var fetchErr error
				done := make(chan struct{})
				verified := mode == "invalid signature" || mode == "valid"
				started := time.Now()
				go func() {
					defer close(done)
					if verified {
						got, fetchErr = auth.resolve(ctx, proof.PlanSHA256)
					} else {
						got, signature, fetchErr = auth.Fetch(ctx, nonce)
					}
				}()
				if err := l.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				c, err := l.AcceptUnix()
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if err := c.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				req, err := io.ReadAll(io.LimitReader(c, 33))
				if err != nil || len(req) != 32 || !verified && !bytes.Equal(req, nonce[:]) || [32]byte(req) == prior {
					t.Fatal("expected a fresh 32-byte nonce followed by EOF", err)
				}
				prior = [32]byte(req)
				msg, err := proof.message(prior, key)
				if err != nil {
					t.Fatal(err)
				}
				sig := ed25519.Sign(private, msg)
				switch mode {
				case "short signature":
					sig = sig[:len(sig)-1]
				case "invalid signature":
					sig[0] ^= 1
				}
				raw, err := json.Marshal(assignmentCustodyReply{Proof: proof, Signature: sig})
				if err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "extra bytes":
					raw = append(raw, 0)
				case "noncanonical":
					raw = append(raw, '\n')
				case "partial cancel":
					raw = raw[:len(raw)/2]
				case "oversize":
					raw = append(raw, bytes.Repeat([]byte{' '}, 8193-len(raw))...)
				}
				if n, err := c.Write(raw); err != nil || n != len(raw) {
					t.Fatal("writing custody reply", n, err)
				}
				switch mode {
				case "partial cancel":
					cancel()
				case "missing EOF deadline", "oversize", "transport cap":
					// Keep the stream open until the caller returns.
				default:
					if err := c.CloseWrite(); err != nil {
						t.Fatal(err)
					}
				}
				wait := 1500 * time.Millisecond
				if mode == "transport cap" {
					wait = 3500 * time.Millisecond
				}
				select {
				case <-done:
				case <-time.After(wait):
					t.Fatal("caller did not finish within the expected bound")
				}
				if mode == "transport cap" && (time.Since(started) < 2*time.Second || ctx.Err() != nil) {
					t.Fatal("expected transport timeout before parent expiry")
				}
				if mode == "partial cancel" && ctx.Err() != context.Canceled || mode == "oversize" && ctx.Err() != nil {
					t.Fatal("unexpected parent context state", ctx.Err())
				}
				if mode == "valid" {
					if fetchErr != nil || got != proof {
						t.Fatal("fresh custody lookup failed", fetchErr)
					}
					return
				}
				if deadline, _ := ctx.Deadline(); mode == "missing EOF deadline" && time.Now().Before(deadline) {
					t.Fatal("returned before deadline without EOF")
				}
				if fetchErr != ErrConflict || got != (assignmentCustodyProof{}) || signature != nil {
					t.Fatal("invalid reply returned custody material", fetchErr)
				}
			}
			if name == "fresh after failure" {
				exchange("invalid signature")
				exchange("valid")
			} else {
				exchange(name)
			}
		})
	}
}
