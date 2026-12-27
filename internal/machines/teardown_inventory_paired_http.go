//go:build unix

package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net/http"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/teardownproof"
)

const pairedChallengePath = "/v1/nodes/teardown-paired-challenge"

// One independently provisioned qualified comparison. The supervisor owns
// the original deadline, purpose, node pin and all issuer inputs. Serve on
// a dedicated listener requiring and verifying client certificates.
type pairedChallengeHandler struct {
	opening        context.Context
	local          teardownproof.PairedChallenge
	selection      pairedIssuerSelection
	issuer, reader *Store
	authority      teardownAssignmentAuthority
	sign           teardownReviewSigner
	used           atomic.Bool
}

func (h *pairedChallengeHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.serve(w, r, h.issue)
}

func (h *pairedChallengeHandler) issue(ctx context.Context, raw []byte) (teardownproof.PairedRevalidation, []byte, error) {
	held, err := h.selection.openQualifiedChallenge(ctx, h.local, raw)
	if err != nil {
		return teardownproof.PairedRevalidation{}, nil, ErrConflict
	}
	defer held.close()
	return held.answer(h.issuer, h.reader, h.authority, h.sign)
}

func (h *pairedChallengeHandler) live(r *http.Request) bool {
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
		sha256.Sum256(leaf.Raw) != h.local.Client.Certificate || len(leaf.URIs) != 1 || leaf.URIs[0] == nil ||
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
func (h *pairedChallengeHandler) serve(w http.ResponseWriter, r *http.Request, issue func(context.Context, []byte) (teardownproof.PairedRevalidation, []byte, error)) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "close")
	refuse := func() { w.WriteHeader(http.StatusForbidden) }
	if !h.live(r) || !pairedChallengeRequest(r) || h.used.Load() || h.local.Purpose == "" ||
		h.local.Purpose != h.selection.purpose || h.selection.legacy != nil || issue == nil {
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
	got, sig, err := issue(ctx, bytes.Clone(raw))
	if err != nil || got != h.local.Expected || len(sig) != ed25519.SignatureSize ||
		!ed25519.Verify(h.local.Plan.ResponseKey[:], raw, sig) || !pairedCustodyLive(ctx) || !h.live(r) {
		refuse()
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(ed25519.SignatureSize))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(sig)
}
