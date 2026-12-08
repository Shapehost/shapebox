package executiongrant

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/guestfilestream"
)

const (
	FileStreamPrepareScope = "linux_guest_file_stream_prepare"
	FileStreamWriteScope   = "linux_guest_file_stream_write"
	FileStreamCommitScope  = "linux_guest_file_stream_commit"
	FileStreamReadScope    = "linux_guest_file_stream_read"
	FileStreamLookupScope  = "linux_guest_file_stream_lookup"
	FileStreamReleaseScope = "linux_guest_file_stream_release"
	FileStreamMaxLifetime  = 30 * time.Second
)

func fileStreamScope(scope string) bool {
	switch scope {
	case FileStreamPrepareScope, FileStreamWriteScope, FileStreamCommitScope, FileStreamReadScope, FileStreamLookupScope, FileStreamReleaseScope:
		return true
	}
	return false
}
func fileStreamHistorical(scope string) bool {
	return scope == FileStreamLookupScope || scope == FileStreamReleaseScope
}

// FileStreamRequestSHA256 binds purpose, immutable command, prepared descriptor,
// and exact lease expiry. It contains metadata only, never file bytes.
func FileStreamRequestSHA256(scope string, c guestfilestream.Command, d *guestfilestream.Descriptor, until time.Time) (string, error) {
	if !fileStreamScope(scope) || c.Validate() != nil || until.IsZero() {
		return "", ErrInvalid
	}
	switch scope {
	case FileStreamWriteScope, FileStreamCommitScope:
		if c.Action != "put" || d == nil || !d.ValidFor(c) {
			return "", ErrInvalid
		}
	case FileStreamReadScope:
		if c.Action != "get" || d == nil || !d.ValidFor(c) {
			return "", ErrInvalid
		}
	default:
		if d != nil {
			return "", ErrInvalid
		}
	}
	h, e := c.SHA256()
	if e != nil {
		return "", ErrInvalid
	}
	descriptor := ""
	if d != nil {
		descriptor, e = d.SHA256()
		if e != nil {
			return "", ErrInvalid
		}
	}
	raw, e := json.Marshal(struct {
		Scope      string    `json:"scope"`
		Command    string    `json:"command_sha256"`
		Descriptor string    `json:"descriptor_sha256,omitempty"`
		ExpiresAt  time.Time `json:"expires_at"`
	}{scope, h, descriptor, until.UTC()})
	if e != nil {
		return "", ErrInvalid
	}
	sum := sha256.Sum256(append([]byte("agents-cloud/file-stream-request/v2\x00"), raw...))
	return hex.EncodeToString(sum[:]), nil
}

// Signing does not replace current principal/runtime authorization. Fresh read,
// write and commit renewals require the caller to recheck those policies.
func (s *Signer) SignFileStream(scope string, c guestfilestream.Command, d *guestfilestream.Descriptor, now, until time.Time) (Grant, error) {
	if now.IsZero() || !until.After(now) || until.After(now.Add(FileStreamMaxLifetime)) {
		return Grant{}, ErrInvalid
	}
	if !fileStreamHistorical(scope) && (c.IssuedAt.After(now.Add(5*time.Second)) || !now.Before(c.ExpiresAt) || until.After(c.ExpiresAt)) {
		return Grant{}, ErrInvalid
	}
	h, e := FileStreamRequestSHA256(scope, c, d, until)
	if e != nil {
		return Grant{}, ErrInvalid
	}
	g, e := s.Sign(h, c.NodeID, c.NodeGenerationSHA256, c.StartOperationID, now)
	if e != nil {
		return Grant{}, e
	}
	g.Payload.Scope = scope
	g.Payload.FileTransferID = c.TransferID
	g.Payload.ExpiresAt = until.UTC()
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func VerifyFileStreamFor(public string, g Grant, scope string, c guestfilestream.Command, d *guestfilestream.Descriptor, now time.Time) error {
	if Verify(public, g, now) != nil {
		return ErrInvalid
	}
	h, e := FileStreamRequestSHA256(scope, c, d, g.Payload.ExpiresAt)
	if e != nil {
		return ErrInvalid
	}
	p := g.Payload
	if p.Scope != scope || p.FileTransferID != c.TransferID || p.CommandSHA256 != h || p.NodeID != c.NodeID || p.NodeGenerationSHA256 != c.NodeGenerationSHA256 || p.OperationID != c.StartOperationID {
		return ErrInvalid
	}
	if !fileStreamHistorical(scope) && (c.IssuedAt.After(now.Add(5*time.Second)) || !now.Before(c.ExpiresAt) || p.ExpiresAt.After(c.ExpiresAt)) {
		return ErrInvalid
	}
	return nil
}
