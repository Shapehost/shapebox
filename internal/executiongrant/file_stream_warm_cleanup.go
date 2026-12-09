package executiongrant

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"github.com/shapehost/shapebox/internal/guestfilestream"
	"time"
)

const FileStreamWarmReleaseScope = "linux_guest_file_stream_warm_release"
const FileStreamWarmLookupScope = "linux_guest_file_stream_warm_lookup"

func warmFileStreamScope(s string) bool {
	return s == FileStreamWarmReleaseScope || s == FileStreamWarmLookupScope
}
func FileStreamWarmRequestSHA256(scope string, w guestfilestream.WarmCleanup, until time.Time) (string, error) {
	if !warmFileStreamScope(scope) || until.IsZero() {
		return "", ErrInvalid
	}
	h, e := w.SHA256()
	if e != nil {
		return "", ErrInvalid
	}
	raw, _ := json.Marshal(struct {
		Scope     string    `json:"scope"`
		Envelope  string    `json:"envelope_sha256"`
		ExpiresAt time.Time `json:"expires_at"`
	}{scope, h, until.UTC()})
	sum := sha256.Sum256(append([]byte("agents-cloud/file-stream-warm-request/v1\x00"), raw...))
	return hex.EncodeToString(sum[:]), nil
}

// SignFileStreamWarm requires independent historical-transfer and current-target
// authorization by its caller. Expired original commands confer no data rights.
func (s *Signer) SignFileStreamWarm(scope string, w guestfilestream.WarmCleanup, now, until time.Time) (Grant, error) {
	if now.IsZero() || !until.After(now) || until.After(now.Add(FileStreamMaxLifetime)) {
		return Grant{}, ErrInvalid
	}
	h, e := FileStreamWarmRequestSHA256(scope, w, until)
	if e != nil {
		return Grant{}, e
	}
	g, e := s.Sign(h, w.Target.NodeID, w.Target.NodeGenerationSHA256, w.Target.StartOperationID, now)
	if e != nil {
		return Grant{}, e
	}
	g.Payload.Scope = scope
	g.Payload.FileTransferID = w.Command.TransferID
	g.Payload.ExpiresAt = until.UTC()
	if !validPayload(g.Payload) {
		return Grant{}, ErrInvalid
	}
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func VerifyFileStreamWarmFor(public string, g Grant, scope string, w guestfilestream.WarmCleanup, now time.Time) error {
	if Verify(public, g, now) != nil {
		return ErrInvalid
	}
	h, e := FileStreamWarmRequestSHA256(scope, w, g.Payload.ExpiresAt)
	if e != nil {
		return ErrInvalid
	}
	p := g.Payload
	if p.Scope != scope || p.CommandSHA256 != h || p.FileTransferID != w.Command.TransferID || p.NodeID != w.Target.NodeID || p.NodeGenerationSHA256 != w.Target.NodeGenerationSHA256 || p.OperationID != w.Target.StartOperationID {
		return ErrInvalid
	}
	return nil
}
