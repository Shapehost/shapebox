//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAssignmentStream(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	tip, _, _, _ := assignmentAuthorityFixture(t)
	for _, name := range []string{
		"verified", "max_node", "zero", "short", "empty_node", "bad_node", "long_node", "missing_request_eof",
		"refusal", "bad_head", "short_signature", "late_cancel", "cancel", "missing_reply_eof", "oversize",
		"malformed", "duplicate", "trailing", "wrong_node", "wrong_key", "replay", "invalid_signature",
	} {
		t.Run(name, func(t *testing.T) {
			client, server := coldStreamPair(t)
			timeout := 5 * time.Second
			if name == "missing_request_eof" || name == "missing_reply_eof" {
				timeout = 300 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			key, nonce := [32]byte(pub), [32]byte{7}
			head := tip
			if name == "max_node" {
				head.NodeID = strings.Repeat("x", 128)
			}
			node := head.NodeID
			body := assignmentJSON(t, head)
			sign := func(challenge [32]byte, raw []byte) []byte {
				msg := append([]byte(assignmentHeadDomain), challenge[:]...)
				return ed25519.Sign(priv, append(msg, raw...))
			}
			calls := 0
			reply := func(step context.Context, id string, challenge [32]byte) (teardownAssignmentAnchor, []byte, error) {
				calls++
				if step.Err() != nil || id != node || challenge == [32]byte{} {
					t.Error("unexpected assignment challenge")
					return teardownAssignmentAnchor{}, nil, ErrConflict
				}
				h := head
				sig := sign(challenge, body)
				switch name {
				case "refusal":
					return h, sig, ErrConflict
				case "bad_head":
					h.Seq = 0
				case "short_signature":
					sig = sig[:len(sig)-1]
				case "late_cancel":
					cancel()
				}
				return h, sig, nil
			}
			done := make(chan error, 1)
			request := append(nonce[:], node...)
			switch name {
			case "verified", "max_node":
				go func() { done <- serveAssignmentWitness(ctx, server, reply) }()
				a := teardownAssignmentAuthority{Retained: head, Witness: pub, Fetch: func(step context.Context, id string, challenge [32]byte) (teardownAssignmentAnchor, []byte, error) {
					return fetchAssignmentWitness(step, client, id, challenge, key)
				}}
				got, err := a.current(ctx)
				if serverErr := <-done; err != nil || serverErr != nil || got != head || calls != 1 {
					t.Fatal("incomplete exchange", err, serverErr, calls)
				}
				return
			case "zero", "short", "empty_node", "bad_node", "long_node", "missing_request_eof",
				"refusal", "bad_head", "short_signature", "late_cancel":
				want := 0
				switch name {
				case "zero":
					clear(request[:32])
				case "short":
					request = request[:31]
				case "empty_node":
					request = request[:32]
				case "bad_node":
					request = append(request, '\n')
				case "long_node":
					request = append(nonce[:], strings.Repeat("x", 129)...)
				case "refusal", "bad_head", "short_signature", "late_cancel":
					want = 1
				}
				if _, err := client.Write(request); err != nil {
					t.Fatal(err)
				}
				if name != "missing_request_eof" {
					if err := client.CloseWrite(); err != nil {
						t.Fatal(err)
					}
				}
				if err := serveAssignmentWitness(ctx, server, reply); err != ErrConflict || calls != want {
					t.Fatal("unexpected server result", err, calls, want)
				}
				if raw, err := io.ReadAll(client); err != nil || len(raw) != 0 {
					t.Fatal("server did not close without replying", err)
				}
				return
			}

			// A malicious peer can sign malformed bytes. Check canonical framing
			// independently of the signature and of the authority's own checks.
			if name == "wrong_key" {
				key[0] ^= 1
			}
			go func() {
				got, sig, err := fetchAssignmentWitness(ctx, client, node, nonce, key)
				if got != (teardownAssignmentAnchor{}) || sig != nil {
					err = nil
				}
				done <- err
			}()
			wire, err := io.ReadAll(io.LimitReader(server, 161))
			if err != nil || !bytes.Equal(wire, request) {
				t.Fatal("unexpected request", err)
			}
			challenge := nonce
			switch name {
			case "malformed":
				body = body[:len(body)-1]
			case "duplicate":
				body = append([]byte(`{"NodeID":"other",`), body[1:]...)
			case "trailing":
				body = append(body, '\n')
			case "wrong_node":
				head.NodeID = "another-node"
				body = assignmentJSON(t, head)
			case "replay":
				challenge[0]++
			}
			raw := append(sign(challenge, body), body...)
			switch name {
			case "invalid_signature":
				raw[0] ^= 1
			case "oversize":
				raw = bytes.Repeat([]byte{1}, 1025)
			case "cancel":
				raw = raw[:1]
			}
			if _, err := server.Write(raw); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "cancel":
				cancel()
			case "missing_reply_eof", "oversize":
				// Leave the peer open to require a deadline or size refusal.
			default:
				if err := server.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			}
			if err := <-done; err != ErrConflict {
				t.Fatal("released disputed response", err)
			}
		})
	}
}

func TestAssignmentExchange(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(priv)
	tip, _, _, _ := assignmentAuthorityFixture(t)
	for _, name := range []string{"verified", "missing", "duplicate", "wrong_node", "late_pin", "peer_failure", "late_cancel"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			dir, err := filepath.EvalSymlinks(t.TempDir())
			pin := [32]byte{1}
			if err != nil || os.Chmod(dir, 0700) != nil || retainAssignmentPin(ctx, dir, [32]byte{}, pin) != nil {
				t.Fatal("retaining digest")
			}
			body := assignmentJSON(t, tip)
			exchanged := false
			authority := streamAssignmentAuthority(tip, [32]byte(pub), func(step context.Context, use func(net.Conn) error) error {
				if name == "wrong_node" {
					t.Fatal("foreign request reached witness")
				}
				if name == "missing" {
					return nil
				}
				return withAssignmentPin(step, dir, false, func(current [32]byte) error {
					if current != pin {
						t.Fatal("unexpected digest")
					}
					client, server := coldStreamPair(t)
					done := make(chan error, 1)
					go func() {
						done <- serveAssignmentWitness(step, server, func(_ context.Context, _ string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
							msg := append([]byte(assignmentHeadDomain), nonce[:]...)
							return tip, ed25519.Sign(priv, append(msg, body...)), nil
						})
					}()
					clientErr := use(client)
					if serverErr := <-done; serverErr != nil || clientErr != nil {
						t.Fatal("wire exchange", clientErr, serverErr)
					}
					exchanged = true
					switch name {
					case "duplicate":
						_ = use(client)
					case "late_pin":
						if err := os.Remove(filepath.Join(dir, "predecessor")); err != nil {
							t.Fatal(err)
						}
					case "peer_failure":
						return ErrConflict
					case "late_cancel":
						cancel()
					}
					return nil
				})
			})
			node := tip.NodeID
			if name == "wrong_node" {
				node += "x"
			}
			head, sig, err := authority.Fetch(ctx, node, [32]byte{5})
			if exchanged != (name != "missing" && name != "wrong_node") {
				t.Fatal("unexpected exchange count")
			}
			if name == "verified" {
				if err != nil || head != tip || len(sig) != ed25519.SignatureSize {
					t.Fatal("missing response", err)
				}
			} else if err != ErrConflict || head != (teardownAssignmentAnchor{}) || sig != nil {
				t.Fatal("released unverified response")
			}
		})
	}
}
