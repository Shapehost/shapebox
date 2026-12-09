package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"time"
)

const FileStreamDiscoveryScope = "linux_guest_file_stream_discovery"

func (s *Signer) SignFileStreamDiscovery(d guestfilestream.Discovery, now, until time.Time) (Grant, error) {
	h, e := d.SHA256()
	if e != nil || now.IsZero() || !until.After(now) || until.After(now.Add(FileStreamMaxLifetime)) {
		return Grant{}, ErrInvalid
	}
	g, e := s.Sign(h, d.NodeID, d.NodeGenerationSHA256, d.StartOperationID, now)
	if e != nil {
		return Grant{}, e
	}
	g.Payload.Scope = FileStreamDiscoveryScope
	g.Payload.FileTransferID = d.TransferID
	g.Payload.ExpiresAt = until.UTC()
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func VerifyFileStreamDiscovery(public string, g Grant, d guestfilestream.Discovery, now time.Time) error {
	h, e := d.SHA256()
	if e != nil || Verify(public, g, now) != nil {
		return ErrInvalid
	}
	p := g.Payload
	if p.Scope != FileStreamDiscoveryScope || p.CommandSHA256 != h || p.FileTransferID != d.TransferID || p.NodeID != d.NodeID || p.NodeGenerationSHA256 != d.NodeGenerationSHA256 || p.OperationID != d.StartOperationID {
		return ErrInvalid
	}
	return nil
}
