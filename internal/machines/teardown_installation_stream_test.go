//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func coldStreamPair(t *testing.T) (*net.UnixConn, *net.UnixConn) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	var streams [2]*net.UnixConn
	for i, fd := range pair {
		unix.CloseOnExec(fd)
		f := os.NewFile(uintptr(fd), "custody")
		c, err := net.FileConn(f)
		f.Close()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		if err := c.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
			t.Fatal(err)
		}
		streams[i] = c.(*net.UnixConn)
	}
	return streams[0], streams[1]
}

func TestColdSuccessorStream(t *testing.T) {
	a := challengeAnchorFixture(t)
	r := a.Expected
	approved := approvedTeardownExport{
		pins: a.Pins, inventory: r.ExportSHA256, approval: r.ApprovalSHA256,
		qualification: r.QualificationReceiptSHA256, issued: r.IssuedAt, expires: r.ExpiresAt,
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	key := [32]byte(pub)
	raw, err := encodeColdSuccessorRecord(a.Pins, r, key, a.Witness)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "successor")
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"verified", "zero", "short", "long", "missing_request_eof", "missing_reply_eof",
		"cancel", "oversize", "duplicate", "trailing", "short_signature", "invalid_signature",
	} {
		t.Run(name, func(t *testing.T) {
			client, server := coldStreamPair(t)
			timeout := 5 * time.Second
			if name == "missing_request_eof" || name == "missing_reply_eof" {
				timeout = 300 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			signs := 0
			source := retainedColdSuccessor{
				path: path, pin: sha256.Sum256(raw), key: key, witness: a.Witness,
				sign: func(_ context.Context, b []byte) ([]byte, error) {
					signs++
					return ed25519.Sign(priv, b), nil
				},
			}
			auth := coldSuccessorCustody{key: key, fetch: func(step context.Context, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
				return fetchColdSuccessor(step, client, nonce)
			}}
			done := make(chan error, 1)
			switch name {
			case "verified":
				go func() { done <- source.serve(ctx, server) }()
				got, err := auth.resolve(ctx, &approved, a.Witness)
				if serverErr := <-done; serverErr != nil || err != nil || got != r.Successor || signs != 1 {
					t.Fatal("incomplete exchange", err, serverErr, signs)
				}
				return
			case "zero", "short", "long", "missing_request_eof":
				nonce := make([]byte, 32)
				nonce[0] = 1
				switch name {
				case "zero":
					clear(nonce)
				case "short":
					nonce = nonce[:31]
				case "long":
					nonce = append(nonce, 1)
				}
				if _, err := client.Write(nonce); err != nil {
					t.Fatal(err)
				}
				if name != "missing_request_eof" {
					if err := client.CloseWrite(); err != nil {
						t.Fatal(err)
					}
				}
				if err := source.serve(ctx, server); err != ErrConflict || signs != 0 {
					t.Fatal("invalid request reached signer", err, signs)
				}
				if reply, err := io.ReadAll(client); err != nil || len(reply) != 0 {
					t.Fatal("refusal did not close cleanly", err)
				}
				return
			}
			go func() {
				if name == "invalid_signature" {
					head, err := auth.resolve(ctx, &approved, a.Witness)
					if head != (teardownAssignmentAnchor{}) {
						err = nil
					}
					done <- err
					return
				}
				head, sig, err := fetchColdSuccessor(ctx, client, [32]byte{1})
				if head != (teardownAssignmentAnchor{}) || sig != nil {
					err = nil
				}
				done <- err
			}()
			nonce, err := io.ReadAll(io.LimitReader(server, 33))
			if err != nil || len(nonce) != 32 || [32]byte(nonce) == [32]byte{} {
				t.Fatal("expected nonce followed by EOF", err)
			}
			reply := coldStreamReply{r.Successor, make([]byte, ed25519.SignatureSize)}
			if name == "short_signature" {
				reply.Signature = reply.Signature[:63]
			}
			body, err := json.Marshal(reply)
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "cancel":
				body = body[:1]
			case "duplicate":
				body = bytes.Replace(body, []byte(`"Successor":`), []byte(`"Successor":{},"Successor":`), 1)
			case "trailing":
				body = append(body, '\n')
			case "oversize":
				body = bytes.Repeat([]byte{' '}, coldReplyLimit+1)
			}
			if _, err := server.Write(body); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "cancel":
				cancel()
			case "missing_reply_eof", "oversize":
				// Leave the peer open to exercise the deadline and length bound.
			default:
				if err := server.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			if err := <-done; err != ErrConflict {
				t.Fatal("released unverified reply", err)
			}
		})
	}
}
