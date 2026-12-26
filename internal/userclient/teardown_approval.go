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
)

var teardownStatementDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)
var errTeardownApproval = errors.New("teardown approval not confirmed")

// SubmitTeardownApproval submits a detached signature once, using the
// operator's current administrator session. A lost reply leaves the outcome
// unknown. Do not retry automatically.
func (c *Client) SubmitTeardownApproval(ctx context.Context, statementSHA256 string, signature []byte) error {
	if c == nil || ctx == nil || ctx.Err() != nil || c.store == nil || c.http == nil || c.cfg.DevLoopback ||
		!strings.HasPrefix(c.cfg.Origin, "https://") || c.session.Origin != c.cfg.Origin || c.authenticated() != nil ||
		!teardownStatementDigest.MatchString(statementSHA256) || len(signature) != ed25519.SignatureSize {
		return errTeardownApproval
	}
	body, err := json.Marshal(struct {
		StatementSHA256 string `json:"statement_sha256"`
		Signature       []byte `json:"signature"`
	}{statementSHA256, signature})
	if err != nil {
		return errTeardownApproval
	}
	s := c.session
	step, cancel := context.WithDeadline(ctx, s.ExpiresAt)
	defer cancel()
	current, err := c.currentSession(step)
	if err != nil || !current.User.PlatformAdmin || current.CSRF != s.CSRF || c.session != s || step.Err() != nil {
		return errTeardownApproval
	}
	submit, stop := context.WithDeadline(step, current.ExpiresAt)
	defer stop()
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
