//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

const pairedChallengePath = "/v1/nodes/teardown-paired-challenge"

// SQL history and custody reads can outlive the reservation checked at
// admission. Spend the signing attempt even on mismatch or signer failure.
func (s *pairedServiceSession) requestSigner(raw []byte, sign teardownReviewSigner) teardownReviewSigner {
	want := bytes.Clone(raw)
	var used atomic.Bool
	return func(ctx context.Context, message []byte) ([]byte, error) {
		if used.Swap(true) || sign == nil || !bytes.Equal(message, want) || !s.reserved() || !pairedCustodyLive(ctx) {
			return nil, ErrConflict
		}
		sig, err := sign(ctx, bytes.Clone(want))
		if err != nil || !s.reserved() || !pairedCustodyLive(ctx) {
			return nil, ErrConflict
		}
		return sig, nil
	}
}

// One independently provisioned qualified comparison. The supervisor owns
// the original deadline, purpose, node pin and all issuer inputs. Serve on
// a dedicated listener requiring and verifying client certificates.
type pairedChallengeHandler struct {
	session        *pairedServiceSession
	opening        context.Context
	local          teardownproof.PairedChallenge
	selection      pairedIssuerSelection
	issuer, reader *Store
	authority      teardownAssignmentAuthority
	sign           teardownReviewSigner
	used           atomic.Bool
}

func (h *pairedChallengeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, nil)
}

func (h *pairedChallengeHandler) issueApprovedStep(step context.Context, b serviceReviewBinding, msg []byte) (teardownproof.PairedRevalidation, []byte, error) {
	if b.selector != h.selection.selectorPin || b.approved == [32]byte{} {
		return teardownproof.PairedRevalidation{}, nil, ErrConflict
	}
	sign := h.session.requestSigner(msg, h.sign)
	held, err := h.selection.openQualifiedChallenge(step, h.local, msg)
	if err != nil {
		return teardownproof.PairedRevalidation{}, nil, ErrConflict
	}
	defer held.close()
	return held.answerApproved(h.issuer, h.reader, h.authority, sign, b.approved)
}

// History has its own supervisor and no selector, plan or fallback.
// The certificate, settled client and response key come from independent
// review. None of these fields is carried by a history challenge.
type pairedHistoryHandler struct {
	session        *pairedServiceSession
	opening        context.Context
	state          pairedRevalidation
	review         qualifiedPlanReview
	responseKey    [32]byte
	issuer, reader *Store
	authority      teardownAssignmentAuthority
	source         teardownReviewSource
	sign           teardownReviewSigner
	used           atomic.Bool
}

func (h *pairedHistoryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, nil)
}

func (h *pairedHistoryHandler) authorized() bool {
	if h == nil {
		return false
	}
	c, p, e := h.review.client, h.review.pin, h.state.expected
	return c.Valid() && c.NodeID == e.NodeID && c.ChallengeID == e.QualificationChallengeID &&
		c.GenerationSHA256 == e.GenerationSHA256 && c.ReceiptSHA256 == e.QualificationReceiptSHA256 &&
		p.NodeID == c.NodeID && p.Certificate == c.Certificate && p.CSRSHA256 == hex.EncodeToString(c.CSR[:]) &&
		p.InstallPlanSHA256 == e.InstallPlanSHA256 && p.ChallengeID == c.ChallengeID &&
		p.GenerationSHA256 == c.GenerationSHA256 && p.ReceiptSHA256 == c.ReceiptSHA256 &&
		h.state.validResponseKey(h.responseKey)
}

func (h *pairedHistoryHandler) issueWithSigner(ctx context.Context, raw []byte, sign teardownReviewSigner) (teardownproof.PairedRevalidation, []byte, error) {
	if !h.authorized() || !pairedCustodyLive(ctx) {
		return teardownproof.PairedRevalidation{}, nil, ErrConflict
	}
	local := teardownproof.PairedChallenge{Expected: h.state.expected}
	nonce, err := local.Match(raw)
	if err != nil {
		return teardownproof.PairedRevalidation{}, nil, ErrConflict
	}
	review := h.review
	return h.state.answerChecked(ctx, h.issuer, h.reader, h.authority, h.source, h.responseKey, sign, nonce, nil, nil, nil, false, &review)
}

type pairedHTTPExchange struct {
	session     *pairedServiceSession
	client      teardownproof.QualifiedClient
	bound       pairedBoundIssuer
	opening     context.Context
	local       teardownproof.PairedChallenge
	certificate [32]byte
	responseKey [32]byte
	used        *atomic.Bool
}

type pairedHTTPIssuer func(context.Context, []byte) (teardownproof.PairedRevalidation, []byte, error)

func (h *pairedHistoryHandler) serve(w http.ResponseWriter, r *http.Request, issue pairedHTTPIssuer) {
	if !h.authorized() {
		refusePairedChallenge(w)
		return
	}
	step := pairedHTTPExchange{
		session: h.session, client: h.review.client,
		bound: func(ctx context.Context, _ serviceReviewBinding, msg []byte) (teardownproof.PairedRevalidation, []byte, error) {
			return h.issueWithSigner(ctx, msg, h.session.requestSigner(msg, h.sign))
		},
		opening: h.opening, local: teardownproof.PairedChallenge{Expected: h.state.expected},
		certificate: h.review.client.Certificate, responseKey: h.responseKey, used: &h.used,
	}
	step.serve(w, r, issue)
}

func (h *pairedChallengeHandler) serve(w http.ResponseWriter, r *http.Request, issue pairedHTTPIssuer) {
	if h == nil || h.local.Purpose == "" || h.local.Purpose != h.selection.purpose || h.selection.legacy != nil {
		refusePairedChallenge(w)
		return
	}
	step := pairedHTTPExchange{
		session: h.session, client: h.local.Client, bound: h.issueApprovedStep, opening: h.opening, local: h.local, certificate: h.local.Client.Certificate,
		responseKey: h.local.Plan.ResponseKey, used: &h.used,
	}
	step.serve(w, r, issue)
}

func refusePairedChallenge(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "close")
	w.WriteHeader(http.StatusForbidden)
}

func (h *pairedHTTPExchange) live(r *http.Request) bool {
	if h == nil || !pairedCustodyLive(h.opening) || r == nil || assignmentReviewExpired(r.Context()) {
		return false
	}
	now := time.Now()
	e := h.local.Expected
	state := r.TLS
	if e.ExpiresAt <= e.IssuedAt || e.ExpiresAt-e.IssuedAt > 300 || now.Unix() < e.IssuedAt || now.Unix() >= e.ExpiresAt ||
		state == nil || state.Version != tls.VersionTLS13 || !state.HandshakeComplete ||
		len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return false
	}
	leaf := state.PeerCertificates[0]
	if leaf == nil || leaf.IsCA || len(leaf.Raw) == 0 || state.VerifiedChains[0][0] == nil || !leaf.Equal(state.VerifiedChains[0][0]) ||
		sha256.Sum256(leaf.Raw) != h.certificate || len(leaf.URIs) != 1 || leaf.URIs[0] == nil ||
		leaf.URIs[0].String() != "spiffe://shapebox/nodes/"+e.NodeID {
		return false
	}
	for _, cert := range state.VerifiedChains[0] {
		if cert == nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return false
		}
	}
	return true
}

func pairedChallengeRequest(r *http.Request) bool {
	const media = "application/octet-stream"
	if r.Method != http.MethodPost || r.ProtoMajor != 1 || r.ProtoMinor != 1 ||
		r.URL == nil || r.URL.Path != pairedChallengePath || r.URL.RawPath != "" || r.RequestURI != pairedChallengePath || r.URL.RequestURI() != pairedChallengePath ||
		r.URL.IsAbs() || r.URL.User != nil || r.URL.Host != "" || r.URL.Fragment != "" ||
		r.Body == nil || r.ContentLength <= 0 || r.ContentLength > teardownproof.MaxPairedChallengeBytes ||
		len(r.TransferEncoding) != 0 || len(r.Trailer) != 0 ||
		r.Header.Get("Content-Type") != media || r.Header.Get("Accept") != media {
		return false
	}
	for key, values := range r.Header {
		if len(values) != 1 {
			return false
		}
		switch key {
		case "Content-Type", "Accept", "User-Agent":
		case "Content-Length":
			if values[0] != strconv.FormatInt(r.ContentLength, 10) {
				return false
			}
		case "Connection":
			if values[0] != "close" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// Refusals disclose no custody or SQL detail. Only one matching request
// can reach the issuer, even if its reply is lost.
func (h *pairedHTTPExchange) serve(w http.ResponseWriter, r *http.Request, issue pairedHTTPIssuer) {
	refuse := func() { refusePairedChallenge(w) }
	if !h.live(r) || !pairedChallengeRequest(r) || h.used == nil || h.used.Load() || (issue == nil && (h.bound == nil || !h.session.reserved())) {
		refuse()
		return
	}
	// The review context is independent of request credentials. Either
	// cancellation ends this exchange. Bound socket I/O as well as SQL.
	end := time.Unix(h.local.Expected.ExpiresAt, 0)
	if deadline, ok := r.Context().Deadline(); ok && deadline.Before(end) {
		end = deadline
	}
	ctx, cancel := context.WithDeadline(h.opening, end)
	defer cancel()
	stop := context.AfterFunc(r.Context(), cancel)
	defer stop()
	deadline, _ := ctx.Deadline()
	control := http.NewResponseController(w)
	if control.SetReadDeadline(deadline) != nil || control.SetWriteDeadline(deadline) != nil {
		refuse()
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, teardownproof.MaxPairedChallengeBytes+1))
	if err != nil || int64(len(raw)) != r.ContentLength || len(r.Trailer) != 0 {
		refuse()
		return
	}
	if _, err := h.local.Match(raw); err != nil || !h.live(r) || !pairedCustodyLive(ctx) || h.used.Swap(true) {
		refuse()
		return
	}
	// Synthetic transport fixtures inject an issuer. ServeHTTP always
	// uses the supervised path and retires it on an uncertain write.
	if issue == nil {
		started := false
		_, _, err := h.session.deliver(ctx, raw, h.local, h.client, h.responseKey, h.bound, func(sig []byte) error {
			if !h.live(r) || !h.session.reserved() || !pairedCustodyLive(ctx) {
				return ErrConflict
			}
			started = true
			if writePairedReply(w, sig) != nil || !h.session.reserved() || control.Flush() != nil || !h.session.reserved() || !h.live(r) {
				return ErrConflict
			}
			return nil
		})
		if err != nil && !started {
			refuse()
		}
		return
	}
	got, sig, err := issue(ctx, bytes.Clone(raw))
	if err != nil || got != h.local.Expected || len(sig) != ed25519.SignatureSize ||
		!ed25519.Verify(h.responseKey[:], raw, sig) || !pairedCustodyLive(ctx) || !h.live(r) {
		refuse()
		return
	}
	_ = writePairedReply(w, sig)
}

func writePairedReply(w http.ResponseWriter, sig []byte) error {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "close")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(ed25519.SignatureSize))
	w.WriteHeader(http.StatusOK)
	n, err := w.Write(sig)
	if err != nil || n != len(sig) {
		return ErrConflict
	}
	return nil
}
