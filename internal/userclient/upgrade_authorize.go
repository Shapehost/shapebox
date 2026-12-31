//go:build linux || darwin

package userclient

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"time"
	"unicode/utf8"

	"github.com/shapehost/shapebox/internal/executiongrant"
	"github.com/shapehost/shapebox/internal/machines"
	"github.com/shapehost/shapebox/internal/release"
	"github.com/shapehost/shapebox/internal/runtimeartifacts"
)

// UpgradeAuthorizationTarget is the administrator's independently reviewed
// input. It never supplies the issuer's installation or release evidence.
// Only the proposal, request key and class go over the wire.
type UpgradeAuthorizationTarget struct {
	Version            int                                `json:"version"`
	Origin             string                             `json:"origin"`
	Actor              string                             `json:"actor_id"`
	KeySHA256          string                             `json:"request_key_sha256"`
	Class              string                             `json:"class"`
	Proposal           machines.UpgradeAuthorizationInput `json:"proposal"`
	ExecutionPublicKey string                             `json:"execution_public_key"`
	CPSchemaVersion    int                                `json:"cp_schema_version"`
	CPRelease          string                             `json:"cp_release"`
	PreviousRelease    string                             `json:"previous_release"`
	StoppedMachines    int                                `json:"stopped_machines"`
	Artifacts          runtimeartifacts.RuntimeArtifacts  `json:"artifacts"`
}

var errUpgradeAuthorization = errors.New("upgrade authorization unconfirmed")

func loadUpgradeTarget(path, pin string) (UpgradeAuthorizationTarget, error) {
	var zero, target UpgradeAuthorizationTarget
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return zero, errUpgradeAuthorization
	}
	dir, err := upgradeDirectory(filepath.Dir(path))
	if err != nil {
		return zero, errUpgradeAuthorization
	}
	raw, err := upgradeReviewFile(dir, filepath.Base(path), 16<<10)
	digest := sha256.Sum256(raw)
	if dir.Close() != nil || err != nil || hex.EncodeToString(digest[:]) != pin || json.Unmarshal(raw, &target) != nil {
		return zero, errUpgradeAuthorization
	}
	b, err := json.Marshal(target)
	if err != nil || !bytes.Equal(b, raw) || target.Version != 1 || !operationIDPattern.MatchString(target.Actor) ||
		target.Class != "ii" || executiongrant.KeyIDFor(target.ExecutionPublicKey) == "" ||
		target.CPSchemaVersion < 1 || target.CPSchemaVersion > 9999 || !target.Artifacts.Valid() ||
		target.StoppedMachines < 0 || target.StoppedMachines > machines.MaxMaintenancePlanMachines {
		return zero, errUpgradeAuthorization
	}
	if target.PreviousRelease != "" {
		if order, err := release.CompareVersions(target.PreviousRelease, target.CPRelease); err != nil || order >= 0 {
			return zero, errUpgradeAuthorization
		}
	} else if _, err := release.CompareVersions(target.CPRelease, target.CPRelease); err != nil {
		return zero, errUpgradeAuthorization
	}
	return target, nil
}

// AuthorizeUpgrade sends one class (ii) request. An error after submission
// can represent a committed grant. Never retry here or choose another key.
func (c *Client) AuthorizeUpgrade(ctx context.Context, node, key, path, pin string) ([]byte, error) {
	if c == nil || ctx == nil || ctx.Err() != nil || c.store == nil || c.cfg.DevLoopback ||
		c.authenticated() != nil || !utf8.ValidString(key) || len(key) > 256 {
		return nil, errUpgradeAuthorization
	}
	target, err := loadUpgradeTarget(path, pin)
	digest := sha256.Sum256([]byte(key))
	if err != nil || target.Origin != c.cfg.Origin || target.Actor != c.session.UserID ||
		target.KeySHA256 != hex.EncodeToString(digest[:]) {
		return nil, errUpgradeAuthorization
	}
	body := machines.UpgradeAuthorizationRequest{Key: key, Class: target.Class, UpgradeAuthorizationInput: target.Proposal}
	raw, err := json.Marshal(body)
	if parsed, ok := machines.ParseUpgradeAuthorization(node, raw); err != nil || !ok || parsed != body {
		return nil, errUpgradeAuthorization
	}
	w, step, cancel, err := c.operatorReview(ctx, time.Time{}, time.Now().Add(30*time.Second))
	if err != nil {
		return nil, errUpgradeAuthorization
	}
	defer cancel()
	live := func() bool {
		return step.Err() == nil && time.Now().Before(w.until) && c.session == w.session &&
			w.session.UserID == target.Actor && w.session.Origin == target.Origin
	}
	req, err := http.NewRequestWithContext(step, http.MethodPost, target.Origin+"/v1/nodes/"+node+"/upgrade-authorize", bytes.NewReader(raw))
	if err != nil || !live() {
		return nil, errUpgradeAuthorization
	}
	req.GetBody = nil
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", target.Origin)
	req.Header.Set("X-CSRF-Token", w.session.CSRF)
	req.AddCookie(&http.Cookie{Name: c.cookieName(), Value: w.session.Cookie})
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, errUpgradeAuthorization
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized {
		_ = c.clearSession()
	}
	if resp.StatusCode != http.StatusOK || len(resp.Header.Values("Content-Type")) != 1 ||
		resp.Header.Get("Content-Type") != "application/json" || len(resp.Header.Values("Cache-Control")) != 1 ||
		resp.Header.Get("Cache-Control") != "no-store" ||
		len(resp.Header.Values("Content-Encoding")) != 0 || resp.ContentLength > 16<<10 || !live() {
		return nil, errUpgradeAuthorization
	}
	reply, err := io.ReadAll(io.LimitReader(resp.Body, (16<<10)+1))
	if err != nil || !live() {
		return nil, errUpgradeAuthorization
	}
	p, ok := body.SignedReply(reply, target.ExecutionPublicKey, time.Now())
	if !ok || p.CPSchemaVersion != target.CPSchemaVersion || p.CPRelease != target.CPRelease ||
		p.PreviousRelease != target.PreviousRelease || p.StoppedMachines != target.StoppedMachines ||
		p.Artifacts != target.Artifacts || !live() {
		return nil, errUpgradeAuthorization
	}
	return reply, nil
}
