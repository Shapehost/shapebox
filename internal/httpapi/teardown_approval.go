package httpapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/shapehost/shapebox/internal/auth"
	"github.com/shapehost/shapebox/internal/machines"
)

var errTeardownApproval = errors.New("teardown approval unavailable")

// EnableTeardownApprovals is called before serving. Only the trusted issuer
// can offer a statement. Review distributes its bytes independently and waits
// outside the HTTP requests. Neither request receives the inventory.
func EnableTeardownApprovals(handler http.Handler, review func(context.Context, []byte) error) (machines.TeardownSessionCollector, error) {
	h, ok := handler.(*Handler)
	if !ok || h == nil || !h.secure || h.service == nil || !h.machines.SharesDatabase(h.service.Database()) || review == nil {
		return nil, errTeardownApproval
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.teardownApprovals != nil {
		return nil, errTeardownApproval
	}
	inbox := &teardownApprovalInbox{}
	h.teardownApprovals = inbox
	return func(ctx context.Context, statement []byte, submit func(context.Context, auth.Principal, []byte) error) error {
		return inbox.collect(ctx, statement, submit, review)
	}, nil
}

type teardownApprovalInbox struct {
	mu     sync.Mutex
	active *teardownOffer
}
type teardownOffer struct {
	ctx      context.Context
	digest   string
	submit   func(context.Context, auth.Principal, []byte) error
	accepted int
}

func (b *teardownApprovalInbox) collect(ctx context.Context, statement []byte, submit func(context.Context, auth.Principal, []byte) error, review func(context.Context, []byte) error) (err error) {
	if ctx == nil || ctx.Err() != nil || len(statement) == 0 || len(statement) > 64<<10 || submit == nil || review == nil {
		return errTeardownApproval
	}
	if _, ok := ctx.Deadline(); !ok {
		return errTeardownApproval
	}
	step, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	digest := sha256.Sum256(statement)
	offer := &teardownOffer{ctx: step, digest: hex.EncodeToString(digest[:]), submit: submit}
	b.mu.Lock()
	if b.active != nil {
		b.mu.Unlock()
		return errTeardownApproval
	}
	b.active = offer
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.active = nil
		if err != nil || step.Err() != nil || offer.accepted != 2 {
			err = errTeardownApproval
		}
	}()
	return review(step, bytes.Clone(statement))
}

// The common browser handler has already authenticated the session, checked
// origin, CSRF, rate limits and step-up, and attached its audit identity.
func (h *Handler) teardownApprovalRequest(w http.ResponseWriter, r *http.Request, p auth.Principal) bool {
	if r.URL.Path != "/v1/admin/teardown-approval" {
		return false
	}
	b := h.teardownApprovals
	if b == nil || !h.secure || r.TLS == nil || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		failure(w, 404, "not_found")
		return true
	}
	if r.Method != http.MethodPost {
		failure(w, 405, "method_not_allowed")
		return true
	}
	if !p.User.PlatformAdmin || p.User.ID == "" || p.SessionID == "" || !time.Now().Before(p.ExpiresAt) {
		failure(w, 403, "forbidden")
		return true
	}
	b.mu.Lock()
	offer := b.active
	b.mu.Unlock()
	if offer == nil {
		failure(w, 409, "conflict")
		return true
	}
	defer r.Body.Close()
	var input struct {
		StatementSHA256 string `json:"statement_sha256"`
		Signature       []byte `json:"signature"`
	}
	// Leave room for MaxBytesReader to detect overflow at the limit.
	body := http.MaxBytesReader(w, r.Body, 512)
	var buf [513]byte
	raw := buf[:0]
	for {
		n, err := body.Read(buf[len(raw):])
		raw = buf[:len(raw)+n]
		if err == io.EOF {
			break
		}
		if err != nil || n == 0 {
			failure(w, 400, "invalid_request")
			return true
		}
	}
	if json.Unmarshal(raw, &input) != nil || len(input.Signature) != ed25519.SignatureSize {
		failure(w, 400, "invalid_request")
		return true
	}
	canonical, err := json.Marshal(input)
	if err != nil || !bytes.Equal(raw, canonical) {
		failure(w, 400, "invalid_request")
		return true
	}
	ctx := machines.WithTeardownApprovalAge(r.Context(), h.policy.MaxAuthAge())
	b.mu.Lock()
	ok := b.active == offer && offer.ctx.Err() == nil && offer.accepted < 2 && input.StatementSHA256 == offer.digest &&
		ctx.Err() == nil && offer.submit(ctx, p, input.Signature) == nil
	if ok {
		offer.accepted++
	}
	b.mu.Unlock()
	if !ok {
		failure(w, 409, "conflict")
		return true
	}
	writeJSON(w, 200, map[string]any{"accepted": true, "statement_sha256": offer.digest})
	return true
}
