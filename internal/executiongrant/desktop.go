package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"github.com/shapehost/shapebox/internal/guestdesktop"
	"time"
)

const (
	DesktopDiscoveryScope = "linux_desktop_discovery"
	DesktopOpenScope      = "linux_desktop_open"
	DesktopRenewScope     = "linux_desktop_renew"
	DesktopMaxLifetime    = 30 * time.Second
)

func desktopOnly(p Payload) bool {
	return p.PTYSessionID == "" && p.FileOperationID == "" && p.ExecOperationID == "" && p.StopOperationID == "" && p.DeleteOperationID == ""
}
func (s *Signer) signDesktop(scope, hash, node, generation, start, session, attachment string, expiry, now time.Time) (Grant, error) {
	g, e := s.Sign(hash, node, generation, start, now)
	if e != nil {
		return Grant{}, e
	}
	now = now.UTC()
	expiry = expiry.UTC()
	if !expiry.After(now) || expiry.After(now.Add(DesktopMaxLifetime)) {
		return Grant{}, ErrInvalid
	}
	g.Payload.Scope = scope
	g.Payload.DesktopSessionID = session
	g.Payload.DesktopAttachmentID = attachment
	g.Payload.ExpiresAt = expiry
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func verifyDesktop(publicKey string, g Grant, scope, hash, node, generation, start, session, attachment string, expiry, now time.Time) error {
	if Verify(publicKey, g, now) != nil {
		return ErrInvalid
	}
	p := g.Payload
	if p.Scope != scope || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != start || p.DesktopSessionID != session || p.DesktopAttachmentID != attachment || (!expiry.IsZero() && !p.ExpiresAt.Equal(expiry)) {
		return ErrInvalid
	}
	return nil
}

// Desktop discovery is scoped to an outstanding CP session challenge. The grant
// authorizes the read; it does not attest that a guest-reported epoch is trusted.
func (s *Signer) SignDesktopDiscovery(d guestdesktop.Discovery, now time.Time) (Grant, error) {
	return s.SignDesktopDiscoveryUntil(d, now, now.Add(DesktopMaxLifetime))
}

// SignDesktopDiscoveryUntil caps authority to the earlier database-authenticated
// principal, session and outstanding challenge deadlines.
func (s *Signer) SignDesktopDiscoveryUntil(d guestdesktop.Discovery, now, until time.Time) (Grant, error) {
	h, e := d.SHA256()
	if e != nil {
		return Grant{}, ErrInvalid
	}
	return s.signDesktop(DesktopDiscoveryScope, h, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, d.SessionID, "", until, now)
}
func VerifyDesktopDiscovery(public string, g Grant, d guestdesktop.Discovery, now time.Time) error {
	h, e := d.SHA256()
	if e != nil {
		return ErrInvalid
	}
	return verifyDesktop(public, g, DesktopDiscoveryScope, h, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, d.SessionID, "", time.Time{}, now)
}
func (s *Signer) SignDesktopOpen(q guestdesktop.Open, now time.Time) (Grant, error) {
	h, e := q.SHA256()
	if e != nil || !q.Request().ValidAt(now) {
		return Grant{}, ErrInvalid
	}
	i := q.Identity
	return s.signDesktop(DesktopOpenScope, h, i.NodeID, i.NodeGenerationSHA256, i.StartOperationID, i.SessionID, i.AttachmentID, q.ExpiresAt, now)
}
func VerifyDesktopOpen(public string, g Grant, q guestdesktop.Open, now time.Time) error {
	h, e := q.SHA256()
	if e != nil {
		return ErrInvalid
	}
	i := q.Identity
	return verifyDesktop(public, g, DesktopOpenScope, h, i.NodeID, i.NodeGenerationSHA256, i.StartOperationID, i.SessionID, i.AttachmentID, q.ExpiresAt, now)
}
func (s *Signer) SignDesktopRenew(q guestdesktop.Renew, now time.Time) (Grant, error) {
	h, e := q.SHA256()
	if e != nil || !q.Request().ValidAt(now) {
		return Grant{}, ErrInvalid
	}
	i := q.Identity
	return s.signDesktop(DesktopRenewScope, h, i.NodeID, i.NodeGenerationSHA256, i.StartOperationID, i.SessionID, i.AttachmentID, q.ExpiresAt, now)
}
func VerifyDesktopRenew(public string, g Grant, q guestdesktop.Renew, now time.Time) error {
	h, e := q.SHA256()
	if e != nil {
		return ErrInvalid
	}
	i := q.Identity
	return verifyDesktop(public, g, DesktopRenewScope, h, i.NodeID, i.NodeGenerationSHA256, i.StartOperationID, i.SessionID, i.AttachmentID, q.ExpiresAt, now)
}
