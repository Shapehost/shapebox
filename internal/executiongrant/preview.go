package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"github.com/shapehost/shapebox/internal/guestpreview"
	"time"
)

const (
	PreviewDiscoveryScope = "linux_preview_discovery"
	PreviewOpenScope      = "linux_preview_open"
	PreviewRenewScope     = "linux_preview_renew"
	PreviewMaxLifetime    = 30 * time.Second
)

func previewOnly(p Payload) bool {
	return p.PTYSessionID == "" && p.FileOperationID == "" && p.ExecOperationID == "" && p.StopOperationID == "" && p.DeleteOperationID == "" && p.DesktopSessionID == "" && p.DesktopAttachmentID == "" && p.FileTransferID == ""
}
func (s *Signer) signPreview(scope, hash, node, generation, start, route, attachment string, expiry, now time.Time) (Grant, error) {
	g, e := s.Sign(hash, node, generation, start, now)
	if e != nil {
		return Grant{}, e
	}
	now = now.UTC()
	expiry = expiry.UTC()
	if !expiry.After(now) || expiry.After(now.Add(PreviewMaxLifetime)) {
		return Grant{}, ErrInvalid
	}
	g.Payload.Scope = scope
	g.Payload.PreviewRouteID = route
	g.Payload.PreviewAttachmentID = attachment
	g.Payload.ExpiresAt = expiry
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func verifyPreview(publicKey string, g Grant, scope, hash, node, generation, start, route, attachment string, expiry, now time.Time) error {
	if Verify(publicKey, g, now) != nil {
		return ErrInvalid
	}
	p := g.Payload
	if p.Scope != scope || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != start || p.PreviewRouteID != route || p.PreviewAttachmentID != attachment || (!expiry.IsZero() && !p.ExpiresAt.Equal(expiry)) {
		return ErrInvalid
	}
	return nil
}

// Preview discovery is scoped to an outstanding CP session challenge. The grant
// authorizes the read; it does not attest that a guest-reported epoch is trusted.
func (s *Signer) SignPreviewDiscovery(d guestpreview.Discovery, now time.Time) (Grant, error) {
	return s.SignPreviewDiscoveryUntil(d, now, now.Add(PreviewMaxLifetime))
}

// SignPreviewDiscoveryUntil caps authority to the earlier database-authenticated
// principal, session and outstanding challenge deadlines.
func (s *Signer) SignPreviewDiscoveryUntil(d guestpreview.Discovery, now, until time.Time) (Grant, error) {
	h, e := d.SHA256()
	if e != nil {
		return Grant{}, ErrInvalid
	}
	return s.signPreview(PreviewDiscoveryScope, h, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, d.RouteID, "", until, now)
}
func VerifyPreviewDiscovery(public string, g Grant, d guestpreview.Discovery, now time.Time) error {
	h, e := d.SHA256()
	if e != nil {
		return ErrInvalid
	}
	return verifyPreview(public, g, PreviewDiscoveryScope, h, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, d.RouteID, "", time.Time{}, now)
}
func (s *Signer) SignPreviewOpen(q guestpreview.Open, now time.Time) (Grant, error) {
	h, e := q.SHA256()
	if e != nil || !q.Request().ValidAt(now) {
		return Grant{}, ErrInvalid
	}
	i := q.Identity
	return s.signPreview(PreviewOpenScope, h, i.NodeID, i.NodeGenerationSHA256, i.StartOperationID, i.RouteID, i.AttachmentID, q.ExpiresAt, now)
}
func VerifyPreviewOpen(public string, g Grant, q guestpreview.Open, now time.Time) error {
	h, e := q.SHA256()
	if e != nil {
		return ErrInvalid
	}
	i := q.Identity
	return verifyPreview(public, g, PreviewOpenScope, h, i.NodeID, i.NodeGenerationSHA256, i.StartOperationID, i.RouteID, i.AttachmentID, q.ExpiresAt, now)
}
func (s *Signer) SignPreviewRenew(q guestpreview.Renew, now time.Time) (Grant, error) {
	h, e := q.SHA256()
	if e != nil || !q.Request().ValidAt(now) {
		return Grant{}, ErrInvalid
	}
	i := q.Identity
	return s.signPreview(PreviewRenewScope, h, i.NodeID, i.NodeGenerationSHA256, i.StartOperationID, i.RouteID, i.AttachmentID, q.ExpiresAt, now)
}
func VerifyPreviewRenew(public string, g Grant, q guestpreview.Renew, now time.Time) error {
	h, e := q.SHA256()
	if e != nil {
		return ErrInvalid
	}
	i := q.Identity
	return verifyPreview(public, g, PreviewRenewScope, h, i.NodeID, i.NodeGenerationSHA256, i.StartOperationID, i.RouteID, i.AttachmentID, q.ExpiresAt, now)
}
