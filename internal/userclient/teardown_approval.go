package userclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/shapehost/shapebox/internal/machines"
)

var teardownStatementDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var errTeardownApproval = errors.New("teardown approval not confirmed")

// Each check limits the remaining operation to both the stored and live
// session lifetimes. A later check cannot extend an earlier deadline.
func (c *Client) teardownAdmin(ctx context.Context) (context.Context, context.CancelFunc, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || c.store == nil || c.http == nil || c.cfg.DevLoopback ||
		!strings.HasPrefix(c.cfg.Origin, "https://") || c.session.Origin != c.cfg.Origin || c.authenticated() != nil {
		return nil, nil, errTeardownApproval
	}
	s := c.session
	step, cancel := context.WithDeadline(ctx, s.ExpiresAt)
	current, err := c.currentSession(step)
	if err != nil || !current.User.PlatformAdmin || current.CSRF != s.CSRF || c.session != s || c.cfg.Origin != s.Origin || step.Err() != nil {
		cancel()
		return nil, nil, errTeardownApproval
	}
	live, stop := context.WithDeadline(step, current.ExpiresAt)
	return live, func() {
		stop()
		cancel()
	}, nil
}

// ApproveTeardownExport signs an independently reviewed statement as the
// current administrator. Only the digest and detached signature are sent.
func (c *Client) ApproveTeardownExport(ctx context.Context, statement []byte, reviewedSHA256 string, key [32]byte, sign func(context.Context, []byte) ([]byte, error)) error {
	if sign == nil || !teardownStatementDigest.MatchString(reviewedSHA256) {
		return errTeardownApproval
	}
	step, cancel, err := c.teardownAdmin(ctx)
	if err != nil {
		return errTeardownApproval
	}
	defer cancel()
	s := c.session
	signature, err := machines.SignTeardownApproval(step, statement, reviewedSHA256, s.UserID, key, sign)
	if err != nil || step.Err() != nil || c.session != s || c.cfg.Origin != s.Origin {
		return errTeardownApproval
	}
	return c.SubmitTeardownApproval(step, reviewedSHA256, signature)
}

// SubmitTeardownApproval submits a detached signature once, using the
// operator's current administrator session. A lost reply leaves the outcome
// unknown. Do not retry automatically.
func (c *Client) SubmitTeardownApproval(ctx context.Context, statementSHA256 string, signature []byte) error {
	if len(signature) != ed25519.SignatureSize || !teardownStatementDigest.MatchString(statementSHA256) {
		return errTeardownApproval
	}
	body, err := json.Marshal(struct {
		StatementSHA256 string `json:"statement_sha256"`
		Signature       []byte `json:"signature"`
	}{statementSHA256, signature})
	if err != nil {
		return errTeardownApproval
	}
	submit, stop, err := c.teardownAdmin(ctx)
	if err != nil {
		return errTeardownApproval
	}
	defer stop()
	s := c.session
	req, err := http.NewRequestWithContext(submit, http.MethodPost, s.Origin+"/v1/admin/teardown-approval", bytes.NewReader(body))
	if err != nil {
		return errTeardownApproval
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", s.Origin)
	req.Header.Set("X-CSRF-Token", s.CSRF)
	req.AddCookie(&http.Cookie{Name: c.cookieName(), Value: s.Cookie})
	resp, err := c.http.Do(req)
	if err != nil {
		return errTeardownApproval
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		_ = c.clearSession()
	}
	if resp.StatusCode != http.StatusOK {
		return errTeardownApproval
	}
	want := `{"accepted":true,"statement_sha256":"` + statementSHA256 + `"}` + "\n"
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(want)+1)))
	if err != nil || submit.Err() != nil || string(data) != want {
		return errTeardownApproval
	}
	return nil
}
