//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shapehost/shapebox/internal/nodepki"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

// Only the separate restart fixture already owns the session claim.
func (h *pairedHistoryHandler) issue(ctx context.Context, raw []byte) (teardownproof.PairedRevalidation, []byte, error) {
	return h.issueWithSigner(ctx, raw, h.sign)
}

func pairedHTTPFixture(t *testing.T) (teardownproof.PairedChallenge, ed25519.PrivateKey, tls.Certificate, *x509.CertPool) {
	t.Helper()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	_, anchor := qualifiedSelectorFixture(t)
	e := anchor.Expected
	now := time.Now()
	e.IssuedAt, e.ExpiresAt = now.Unix()-1, now.Unix()+120
	ca, key, err := nodepki.GenerateCA()
	must(err)
	issuer, err := nodepki.LoadIssuer(ca, key)
	must(err)
	priv, raw, err := nodepki.GenerateAgentCSR()
	must(err)
	csr, err := nodepki.ParseCSR(raw)
	must(err)
	cert, _, err := issuer.Issue(csr, e.NodeID, "lab")
	must(err)
	pair, err := tls.X509KeyPair(cert, priv)
	must(err)
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid node CA")
	}
	public, signer, err := ed25519.GenerateKey(nil)
	must(err)
	local := teardownproof.PairedChallenge{
		Expected: e, Purpose: teardownproof.QualifiedPreApply,
		Plan: teardownproof.PairedPlan{
			Plan: [32]byte{1}, Signature: [32]byte{2}, PlanFile: [32]byte{3}, Intent: [32]byte{4},
			Complete: [32]byte{5}, DataIdentity: [32]byte{6}, Request: [32]byte{7}, Graph: [32]byte{8}, ResponseKey: [32]byte(public),
		},
		Client: teardownproof.QualifiedClient{
			NodeID: e.NodeID, ChallengeID: e.QualificationChallengeID, ReceiptSHA256: e.QualificationReceiptSHA256, GenerationSHA256: e.GenerationSHA256,
			Certificate: sha256.Sum256(pair.Certificate[0]), CSR: sha256.Sum256(csr.Raw), RequestKeySHA256: [32]byte{1}, Sequence: 1, Epoch: 1,
			IssuedMicros: now.Add(-time.Minute).UnixMicro(), AcceptedMicros: now.UnixMicro(),
			ExpiresMicros: now.Add(time.Minute).UnixMicro(), ValidUntilMicros: now.Add(10 * time.Minute).UnixMicro(),
		},
	}
	return local, signer, pair, roots
}

func TestPairedChallengeHandlerTLS(t *testing.T) {
	local, signer, pair, roots := pairedHTTPFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	end, _ := ctx.Deadline()
	raw, err := local.Encode([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	h := &pairedChallengeHandler{opening: ctx, local: local, selection: pairedIssuerSelection{purpose: local.Purpose}}
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.serve(w, r, func(step context.Context, b []byte) (teardownproof.PairedRevalidation, []byte, error) {
			calls.Add(1)
			deadline, ok := step.Deadline()
			if !ok || deadline.After(end) || !bytes.Equal(b, raw) {
				return teardownproof.PairedRevalidation{}, nil, ErrConflict
			}
			return local.Expected, ed25519.Sign(signer, b), nil
		})
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	tr := client.Transport.(*http.Transport)
	tr.TLSClientConfig.Certificates = []tls.Certificate{pair}
	tr.DisableCompression = true
	for _, name := range []string{"credential", "wrong purpose", "valid", "replay"} {
		b := raw
		if name == "wrong purpose" {
			other := local
			other.Purpose = teardownproof.QualifiedReview
			b, err = other.Encode([32]byte{1})
			if err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, server.URL+pairedChallengePath, bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		req.Close = true
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("Accept", "application/octet-stream")
		if name == "credential" {
			req.Header.Set("Cookie", "session=fixture")
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(name, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal(name, err)
		}
		if name == "valid" {
			if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/octet-stream" ||
				resp.ContentLength != ed25519.SignatureSize || !ed25519.Verify(local.Plan.ResponseKey[:], raw, body) {
				t.Fatal("missing verified signature", resp.StatusCode)
			}
		} else if resp.StatusCode != http.StatusForbidden || len(body) != 0 {
			t.Fatal("unexpected response", name, resp.StatusCode)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("expected one issuer invocation", calls.Load())
	}
}

type pairedHTTPRecorder struct{ *httptest.ResponseRecorder }

func (pairedHTTPRecorder) SetReadDeadline(time.Time) error  { return nil }
func (pairedHTTPRecorder) SetWriteDeadline(time.Time) error { return nil }

// Admit each phase through the supervisor API. Reserve nonce 1 for the
// actual pre-apply request handled by ServeHTTP.
func pairedHTTPPreApplySession(t *testing.T, ctx context.Context, final teardownproof.PairedChallenge, signer ed25519.PrivateKey, selector [32]byte) *pairedServiceSession {
	t.Helper()
	session, err := reservedPairedSession(t, ctx, final.Expected, final.Client, final.Plan.ResponseKey)
	if err != nil {
		t.Fatal(err)
	}
	binding := serviceReviewBinding{plan: final.Plan, selector: selector, approved: [32]byte{42}}
	for n := byte(1); n <= 10; n++ {
		local := teardownproof.PairedChallenge{Expected: final.Expected}
		var expected serviceReviewBinding
		switch n {
		case 4:
			if err := session.admit(teardownproof.QualifiedReview, binding); err != nil {
				t.Fatal(err)
			}
		case 7:
			local = final
			local.Purpose = teardownproof.QualifiedReview
			expected = binding
		case 8:
			if err := session.admit(teardownproof.QualifiedPreApply, binding); err != nil {
				t.Fatal(err)
			}
		}
		raw, err := local.Encode([32]byte{n + 1})
		if err != nil {
			t.Fatal(err)
		}
		got, sig, err := session.deliver(ctx, raw, local, final.Client, final.Plan.ResponseKey, func(_ context.Context, pins serviceReviewBinding, msg []byte) (teardownproof.PairedRevalidation, []byte, error) {
			if pins != expected {
				t.Fatal("wrong service binding", n)
			}
			return local.Expected, ed25519.Sign(signer, msg), nil
		}, func([]byte) error { return nil })
		if err != nil || got != local.Expected || !ed25519.Verify(final.Plan.ResponseKey[:], raw, sig) {
			t.Fatal("failed service setup", n, err)
		}
	}
	return session
}

func TestPairedChallengeHandlerRefusals(t *testing.T) {
	local, signer, pair, _ := pairedHTTPFixture(t)
	raw, err := local.Encode([32]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"no deadline", "canceled", "expired", "no tls", "tls12", "no chain", "pin", "spiffe", "method", "query",
		"authorization", "encoding", "duplicate", "accept", "trailer", "chunked", "too large", "long", "short",
		"purpose", "changed request", "bad signature", "changed observation", "issuer error", "late cancellation", "missing custody",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			h := &pairedChallengeHandler{opening: ctx, local: local, selection: pairedIssuerSelection{purpose: local.Purpose}}
			req := httptest.NewRequest(http.MethodPost, pairedChallengePath, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set("Accept", "application/octet-stream")
			req.Header.Set("Content-Length", strconv.Itoa(len(raw)))
			cert := *leaf
			req.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{&cert}, VerifiedChains: [][]*x509.Certificate{{&cert}}}
			want := 0
			switch name {
			case "no deadline":
				h.opening = context.Background()
			case "canceled":
				cancel()
			case "expired":
				h.local.Expected.ExpiresAt = time.Now().Unix()
			case "no tls":
				req.TLS = nil
			case "tls12":
				req.TLS.Version = tls.VersionTLS12
			case "no chain":
				req.TLS.VerifiedChains = nil
			case "pin":
				h.local.Client.Certificate[0] ^= 1
			case "spiffe":
				cert.URIs = nil
			case "method":
				req.Method = http.MethodGet
			case "query":
				req.URL.RawQuery = "extra=1"
			case "authorization":
				req.Header.Set("Authorization", "Bearer fixture")
			case "encoding":
				req.Header.Set("Accept-Encoding", "gzip")
			case "duplicate":
				req.Header.Add("Content-Type", "application/octet-stream")
			case "accept":
				req.Header.Del("Accept")
			case "trailer":
				req.Trailer = http.Header{"Extra": {"value"}}
			case "chunked":
				req.TransferEncoding = []string{"chunked"}
			case "too large":
				req.ContentLength = teardownproof.MaxPairedChallengeBytes + 1
				req.Header.Set("Content-Length", strconv.FormatInt(req.ContentLength, 10))
			case "long":
				req.Body = io.NopCloser(bytes.NewReader(append(bytes.Clone(raw), 1)))
			case "short":
				req.Body = io.NopCloser(bytes.NewReader(raw[:len(raw)-1]))
			case "purpose":
				h.selection.purpose = teardownproof.QualifiedReview
			case "changed request", "bad signature", "changed observation", "issuer error", "late cancellation":
				want = 1
			}
			rec := pairedHTTPRecorder{httptest.NewRecorder()}
			calls := 0
			if name == "missing custody" {
				restart, _ := restartCustodyFixture(t)
				pin, err := restart.Current(ctx)
				if err != nil {
					t.Fatal(err)
				}
				h.session = pairedHTTPPreApplySession(t, ctx, local, signer, pin)
				h.selection.selectorPin, h.selection.selector = pin, restart.SelectorPath
				h.selection.anchor = restart.AnchorPath
				fetches := 0
				h.selection.fetch = func(context.Context, [32]byte) (pairedCustodyProof, []byte, error) {
					fetches++
					return pairedCustodyProof{}, nil, ErrConflict
				}
				h.ServeHTTP(rec, req)
				if !h.used.Load() || fetches != 1 || !h.session.failed || h.session.completed != 10 {
					t.Fatal("missing custody did not retire the pre-apply session", fetches)
				}
			} else {
				h.serve(rec, req, func(_ context.Context, message []byte) (teardownproof.PairedRevalidation, []byte, error) {
					calls++
					got := local.Expected
					if name == "changed request" {
						message[len(message)-1] ^= 1
					}
					sig := ed25519.Sign(signer, message)
					switch name {
					case "bad signature":
						sig[0] ^= 1
					case "changed observation":
						got.Successor.Seq++
					case "issuer error":
						return got, sig, ErrConflict
					case "late cancellation":
						cancel()
					}
					return got, sig, nil
				})
			}
			if calls != want || rec.Code != http.StatusForbidden || rec.Body.Len() != 0 {
				t.Fatal("unexpected exchange", calls, rec.Code, rec.Body.Len())
			}
		})
	}
}

func TestPairedHistoryHandler(t *testing.T) {
	local, signer, pair, _ := pairedHTTPFixture(t)
	selector, anchor := qualifiedSelectorFixture(t)
	pin := selector.Enrollment
	pin.Certificate = local.Client.Certificate
	pin.CSRSHA256 = hex.EncodeToString(local.Client.CSR[:])
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	nonce := [32]byte{1}
	raw, err := local.Expected.Message(nonce)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"valid", "review", "pre-apply", "wrong leaf", "wrong node", "wrong enrollment", "wrong client",
		"wrong key", "shared key", "missing key", "changed observation", "late cancellation", "missing database",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			h := &pairedHistoryHandler{
				opening: ctx, state: pairedRevalidation{expected: local.Expected, pins: anchor.Pins, witness: anchor.Witness},
				review: qualifiedPlanReview{pin: pin, client: local.Client}, responseKey: local.Plan.ResponseKey,
			}
			body := raw
			want := 0
			switch name {
			case "review", "pre-apply":
				other := local
				other.Purpose = teardownproof.QualifiedPurpose(name)
				b, err := other.Encode(nonce)
				if err != nil {
					t.Fatal(err)
				}
				body = b
			case "wrong leaf":
				h.review.client.Certificate[0] ^= 1
				h.review.pin.Certificate = h.review.client.Certificate
			case "wrong node":
				h.review.client.NodeID = local.Expected.Actor
			case "wrong enrollment":
				h.review.pin.Certificate[0] ^= 1
			case "wrong client":
				h.review.client.Sequence = 0
			case "shared key":
				h.responseKey = anchor.Witness
			case "missing key":
				h.responseKey = [32]byte{}
			case "wrong key":
				h.responseKey[0] ^= 1
				want = 1
			case "valid", "changed observation", "late cancellation":
				want = 1
			}
			calls := 0
			request := func() pairedHTTPRecorder {
				req := httptest.NewRequest(http.MethodPost, pairedChallengePath, bytes.NewReader(body))
				req.Header.Set("Content-Type", "application/octet-stream")
				req.Header.Set("Accept", "application/octet-stream")
				req.TLS = &tls.ConnectionState{
					HandshakeComplete: true, Version: tls.VersionTLS13,
					PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}},
				}
				rec := pairedHTTPRecorder{httptest.NewRecorder()}
				if name == "missing database" {
					session, err := reservedPairedSession(t, ctx, local.Expected, local.Client, local.Plan.ResponseKey)
					if err != nil {
						t.Fatal(err)
					}
					h.session = session
					h.sign = func(context.Context, []byte) ([]byte, error) {
						t.Fatal("missing database reached signer")
						return nil, ErrConflict
					}
					h.ServeHTTP(rec, req)
					if !h.used.Load() || !session.failed || session.completed != 0 || session.seen[0] != nonce {
						t.Fatal("missing database did not retire the history session")
					}
					return rec
				}
				h.serve(rec, req, func(step context.Context, b []byte) (teardownproof.PairedRevalidation, []byte, error) {
					calls++
					if !pairedCustodyLive(step) || !bytes.Equal(b, raw) {
						t.Fatal("unexpected history request")
					}
					got := local.Expected
					switch name {
					case "changed observation":
						got.Successor.Seq++
					case "late cancellation":
						cancel()
					}
					return got, ed25519.Sign(signer, b), nil
				})
				return rec
			}
			rec := request()
			if name == "valid" {
				if rec.Code != http.StatusOK || !ed25519.Verify(h.responseKey[:], raw, rec.Body.Bytes()) {
					t.Fatal("missing history signature")
				}
				rec = request()
			}
			if calls != want || rec.Code != http.StatusForbidden || rec.Body.Len() != 0 || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("unexpected exchange", calls, rec.Code, rec.Body.Len())
			}
		})
	}
}

type pairedReplyRecorder struct {
	pairedHTTPRecorder
	mode                     string
	afterFlush               func()
	cancel                   context.CancelFunc
	headers, writes, flushes int
}

func (w *pairedReplyRecorder) WriteHeader(code int) {
	w.headers++
	w.ResponseRecorder.WriteHeader(code)
}
func (w *pairedReplyRecorder) Write(b []byte) (int, error) {
	w.writes++
	switch w.mode {
	case "short":
		return w.ResponseRecorder.Write(b[:len(b)-1])
	case "write":
		return 0, io.ErrClosedPipe
	}
	return w.ResponseRecorder.Write(b)
}
func (w *pairedReplyRecorder) FlushError() error {
	w.flushes++
	switch w.mode {
	case "flush":
		return io.ErrClosedPipe
	case "cancel":
		w.cancel()
	}
	w.ResponseRecorder.Flush()
	if w.afterFlush != nil {
		w.afterFlush()
	}
	return nil
}

func TestPairedHTTPPublication(t *testing.T) {
	final, signer, pair, _ := pairedHTTPFixture(t)
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	local := teardownproof.PairedChallenge{Expected: final.Expected}
	nonce := [32]byte{17}
	raw, err := local.Encode(nonce)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"success", "unprovisioned", "unreserved", "short", "write", "flush", "cancel", "provision_lost"} {
		t.Run(mode, func(t *testing.T) {
			ctx, closeSession := context.WithTimeout(t.Context(), time.Minute)
			defer closeSession()
			session, err := reservedPairedSession(t, ctx, local.Expected, final.Client, final.Plan.ResponseKey)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			step := pairedHTTPExchange{session: session, opening: ctx, client: final.Client, certificate: final.Client.Certificate, local: local, responseKey: final.Plan.ResponseKey, used: new(atomic.Bool),
				bound: func(_ context.Context, _ serviceReviewBinding, b []byte) (teardownproof.PairedRevalidation, []byte, error) {
					calls++
					return local.Expected, ed25519.Sign(signer, b), nil
				}}
			if mode == "unprovisioned" {
				step.session = nil
			} else if mode == "unreserved" {
				step.session, err = newPairedServiceSession(ctx, local.Expected, final.Client, final.Plan.ResponseKey)
				if err != nil {
					t.Fatal(err)
				}
			}
			request, cancel := context.WithCancel(t.Context())
			defer cancel()
			req := httptest.NewRequestWithContext(request, http.MethodPost, pairedChallengePath, bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/octet-stream")
			req.Header.Set("Accept", "application/octet-stream")
			req.TLS = &tls.ConnectionState{HandshakeComplete: true, Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{{leaf}}}
			rec := &pairedReplyRecorder{pairedHTTPRecorder: pairedHTTPRecorder{httptest.NewRecorder()}, mode: mode, cancel: cancel}
			if mode == "provision_lost" {
				rec.afterFlush = session.provision.close
			}
			step.serve(rec, req, nil)
			if mode == "provision_lost" && (!rec.Flushed || !session.reservation.intact() || session.live() || !ed25519.Verify(step.responseKey[:], raw, rec.Body.Bytes())) {
				t.Fatal("uncertain flush did not retain the spent reservation")
			}
			if rec.headers != 1 {
				t.Fatal("unexpected header count", rec.headers)
			}
			if mode == "unprovisioned" || mode == "unreserved" {
				if rec.Code != http.StatusForbidden || calls != 0 || step.used.Load() || rec.writes != 0 || rec.flushes != 0 {
					t.Fatal("unprovisioned exchange reached issuer")
				}
				return
			}
			wantFlush := 1
			if mode == "short" || mode == "write" {
				wantFlush = 0
			}
			if calls != 1 || !step.used.Load() || session.seen[0] != nonce || rec.Code != http.StatusOK || rec.writes != 1 || rec.flushes != wantFlush {
				t.Fatal("wrong publication boundary", calls, rec.Code, rec.writes, rec.flushes)
			}
			if mode == "success" {
				if session.failed || session.completed != 1 || !ed25519.Verify(step.responseKey[:], raw, rec.Body.Bytes()) {
					t.Fatal("missing verified reply")
				}
			} else if !session.failed || session.completed != 0 {
				t.Fatal("uncertain publication advanced session")
			}
		})
	}
}
