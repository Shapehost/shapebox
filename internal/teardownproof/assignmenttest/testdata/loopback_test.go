// Test overlay only. No listener or challenge protocol is part of the product.
package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/audit"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

func assignmentKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// All keys are ephemeral. The two client certificates share the same CA.
// A valid chain alone does not grant permission to challenge this node.
func assignmentTLS(t *testing.T) (*x509.CertPool, tls.Certificate, tls.Certificate, tls.Certificate) {
	t.Helper()
	now := time.Now()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour)}
	key := assignmentKey(t)
	issue := func(cert *x509.Certificate, k ed25519.PrivateKey) tls.Certificate {
		raw, err := x509.CreateCertificate(rand.Reader, cert, root, k.Public(), key)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{raw}, Leaf: leaf, PrivateKey: k}
	}
	root = issue(root, key).Leaf
	roots := x509.NewCertPool()
	roots.AddCert(root)
	leaf := func(n int64, usage x509.ExtKeyUsage) tls.Certificate {
		c := &x509.Certificate{SerialNumber: big.NewInt(n), KeyUsage: x509.KeyUsageDigitalSignature,
			ExtKeyUsage: []x509.ExtKeyUsage{usage}, NotBefore: root.NotBefore, NotAfter: root.NotAfter}
		if usage == x509.ExtKeyUsageServerAuth {
			c.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
		}
		return issue(c, assignmentKey(t))
	}
	return roots, leaf(2, x509.ExtKeyUsageServerAuth), leaf(3, x509.ExtKeyUsageClientAuth), leaf(4, x509.ExtKeyUsageClientAuth)
}

type loopChallenge struct {
	Node  string
	Nonce [32]byte
}
type loopReply struct {
	Anchor    teardownAssignmentAnchor
	Signature []byte
}

// Only the canonical test envelopes are accepted. Unknown fields, duplicate
// keys, shortened fixed arrays, trailing bytes and oversized bodies refuse.
func readLoopBody(body io.Reader, dst any) bool {
	b, err := io.ReadAll(io.LimitReader(body, 4097))
	if err != nil || len(b) > 4096 || json.Unmarshal(b, dst) != nil {
		return false
	}
	canonical, err := json.Marshal(dst)
	return err == nil && bytes.Equal(canonical, b)
}

func RunAssignmentWitnessLoopback(t *testing.T, reader func(*testing.T, context.Context, teardownproof.AssignmentHead,
	ed25519.PublicKey, ed25519.PublicKey, ed25519.PublicKey,
	func(context.Context, string, [32]byte) (teardownproof.AssignmentAnchor, []byte, error),
	*bool) func() bool) {
	tip, rows, records, want := assignmentAuthorityFixture(t)
	retained := tip
	retained.Seq, retained.Hash = 2, [32]byte(rows[1].RowHash)
	witness := assignmentKey(t)
	pub := witness.Public().(ed25519.PublicKey)
	inventory := assignmentKey(t).Public().(ed25519.PublicKey)
	execution := assignmentKey(t).Public().(ed25519.PublicKey)
	roots, server, allowed, other := assignmentTLS(t)
	for _, tc := range []struct {
		mode string
		// Counts include two control-plane challenges and the first two
		// node challenges. Change one condition on the third node challenge.
		handlers, calls, reads, signs int
	}{
		{"stable", 5, 5, 10, 5},
		{"replay", 5, 4, 8, 4},
		{"signed stale tip", 5, 5, 10, 5},
		{"changed while signing", 5, 5, 10, 5},
		{"wrong node", 5, 5, 8, 4},
		{"disabled reviewer", 4, 4, 8, 4},
		{"different trusted client", 5, 4, 8, 4},
		{"missing client certificate", 4, 4, 8, 4},
		{"wrong server name", 4, 4, 8, 4},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			var mu sync.Mutex
			var handlers, calls, reads, signs int
			var previous loopReply
			nonces := map[[32]byte]bool{}
			w := teardownAssignmentWitness{retained: retained, witness: [32]byte(pub), inventory: [32]byte(inventory), execution: [32]byte(execution)}
			w.observe = func(context.Context) (teardownAssignmentAnchor, []audit.Row, error) {
				reads++
				if (tc.mode == "signed stale tip" && calls == 5) || (tc.mode == "changed while signing" && reads == 10) {
					return retained, rows[:2], nil
				}
				return tip, rows, nil
			}
			w.sign = func(_ context.Context, msg []byte) ([]byte, error) { signs++; return ed25519.Sign(witness, msg), nil }

			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
				mu.Lock()
				defer mu.Unlock()
				handlers++
				if r.Method != "POST" || r.URL.RequestURI() != "/challenge" || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 ||
					len(r.TLS.VerifiedChains) == 0 || !r.TLS.PeerCertificates[0].Equal(allowed.Leaf) {
					out.WriteHeader(http.StatusForbidden)
					return
				}
				var q loopChallenge
				if !readLoopBody(r.Body, &q) || q.Nonce == [32]byte{} || nonces[q.Nonce] {
					t.Error("invalid challenge")
					out.WriteHeader(http.StatusBadRequest)
					return
				}
				nonces[q.Nonce] = true
				if handlers == 5 && tc.mode == "replay" {
					data, _ := json.Marshal(previous)
					out.Write(data)
					return
				}
				calls++
				deadline, stop := context.WithTimeout(r.Context(), 5*time.Second)
				defer stop()
				anchor, sig, err := w.reply(deadline, q.Node, q.Nonce)
				if err != nil {
					if sig != nil || anchor != (teardownAssignmentAnchor{}) {
						t.Error("refusal returned bytes")
					}
					out.WriteHeader(http.StatusConflict)
					return
				}
				previous = loopReply{anchor, sig}
				data, _ := json.Marshal(previous)
				out.Write(data)
			}))
			if !srv.Listener.Addr().(*net.TCPAddr).IP.IsLoopback() {
				srv.Close()
				t.Fatal("not loopback")
			}
			srv.Config.ErrorLog = log.New(io.Discard, "", 0)
			srv.TLS = &tls.Config{Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
			srv.StartTLS()
			defer srv.Close()

			requests := 0
			var lastReply loopReply
			var lastStatus int
			fetch := func(ctx context.Context, node string, nonce [32]byte) (teardownAssignmentAnchor, []byte, error) {
				requests++
				cfg := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{allowed}}
				if requests == 5 {
					switch tc.mode {
					case "missing client certificate":
						cfg.Certificates = nil
					case "different trusted client":
						cfg.Certificates = []tls.Certificate{other}
					case "wrong server name":
						cfg.ServerName = "other.invalid"
					case "wrong node":
						node = "other"
					}
				}
				// A new connection on each request forces fresh client authentication.
				tr := &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true, MaxResponseHeaderBytes: 4096}
				defer tr.CloseIdleConnections()
				req, err := http.NewRequestWithContext(ctx, "POST", srv.URL+"/challenge", bytes.NewReader(assignmentJSON(t, loopChallenge{node, nonce})))
				if err != nil {
					t.Fatal(err)
				}
				lastStatus = 0
				response, err := tr.RoundTrip(req)
				if err != nil {
					return teardownAssignmentAnchor{}, nil, err
				}
				defer response.Body.Close()
				lastStatus = response.StatusCode
				var reply loopReply
				if response.StatusCode != http.StatusOK {
					if data, err := io.ReadAll(io.LimitReader(response.Body, 1)); err != nil || len(data) != 0 {
						t.Fatal("refusal exposed data")
					}
					return teardownAssignmentAnchor{}, nil, ErrConflict
				}
				if !readLoopBody(response.Body, &reply) {
					t.Error("malformed response")
					return teardownAssignmentAnchor{}, nil, ErrConflict
				}
				if requests == 5 {
					switch tc.mode {
					case "replay":
						if reply.Anchor != lastReply.Anchor || !bytes.Equal(reply.Signature, lastReply.Signature) {
							t.Fatal("did not replay previous response")
						}
					case "signed stale tip":
						message := append([]byte(assignmentHeadDomain), nonce[:]...)
						if reply.Anchor != retained || !ed25519.Verify(pub, append(message, assignmentJSON(t, retained)...), reply.Signature) {
							t.Fatal("missing authentic stale response")
						}
					}
				}
				lastReply = reply
				return reply.Anchor, reply.Signature, nil
			}
			authority := teardownAssignmentAuthority{Retained: retained, Witness: pub, Fetch: fetch}
			reviewed, err := authority.verify(ctx, rows, records)
			if err != nil || reviewed.Anchor != tip || reviewed.AssignmentsSHA256 != want.SHA256() || requests != 2 {
				t.Fatal("chain review", err, requests)
			}
			disabled := false
			observe := reader(t, ctx, reviewed, pub, inventory, execution, fetch, &disabled)
			if !observe() || !observe() || requests != 4 {
				t.Fatal("stable initial reads")
			}
			disabled = tc.mode == "disabled reviewer"
			if observe() != (tc.mode == "stable") {
				t.Fatal("unexpected final read")
			}
			mu.Lock()
			defer mu.Unlock()
			expectedRequests, expectedStatus := 5, http.StatusOK
			switch tc.mode {
			case "disabled reviewer":
				expectedRequests = 4
			case "wrong node", "changed while signing":
				expectedStatus = http.StatusConflict
			case "different trusted client":
				expectedStatus = http.StatusForbidden
			case "missing client certificate", "wrong server name":
				expectedStatus = 0
			}
			if requests != expectedRequests || lastStatus != expectedStatus {
				t.Fatalf("requests %d last HTTP status %d", requests, lastStatus)
			}
			if handlers != tc.handlers || calls != tc.calls || reads != tc.reads || signs != tc.signs || ctx.Err() != nil {
				t.Fatalf("handlers %d replies %d reads %d signatures %d deadline %v", handlers, calls, reads, signs, ctx.Err())
			}
		})
	}
}
