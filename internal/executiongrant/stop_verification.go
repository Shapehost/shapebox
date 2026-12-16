package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"time"
)

// StopVerificationRequest is created by the original helper after an
// eligible timeout. Approval is only for rechecking the two sources. Its
// dedicated signing domain cannot authorize a stop, signal or publication.
type StopVerificationRequest struct {
	NodeID                string `json:"node_id"`
	NodeGenerationSHA256  string `json:"node_generation_sha256"`
	OperationID           string `json:"operation_id"`
	CommandSHA256         string `json:"command_sha256"`
	StopOperationID       string `json:"stop_operation_id"`
	ShutdownRequestSHA256 string `json:"shutdown_request_sha256"`
	Challenge             string `json:"challenge"`
}

func (r StopVerificationRequest) Valid() bool {
	return nodePattern.MatchString(r.NodeID) && hex64.MatchString(r.NodeGenerationSHA256) &&
		hex32.MatchString(r.OperationID) && hex64.MatchString(r.CommandSHA256) &&
		hex32.MatchString(r.StopOperationID) && r.OperationID != r.StopOperationID &&
		hex64.MatchString(r.ShutdownRequestSHA256) && hex64.MatchString(r.Challenge)
}

type StopVerificationApproval struct {
	Request   StopVerificationRequest `json:"request"`
	IssuedAt  time.Time               `json:"issued_at"`
	ExpiresAt time.Time               `json:"expires_at"`
	Signature string                  `json:"signature"`
}

func (a StopVerificationApproval) signingBytes() ([]byte, error) {
	a.Signature = ""
	raw, err := json.Marshal(a)
	return append([]byte("shapebox/stop-source-verification/v1\x00"), raw...), err
}

// SignStopVerification is reserved for a control plane that has rechecked
// the authenticated node, pending stop, command and held reservations.
func (s *Signer) SignStopVerification(r StopVerificationRequest, now time.Time) (StopVerificationApproval, error) {
	if s == nil || len(s.key) != ed25519.PrivateKeySize || !r.Valid() || now.IsZero() {
		return StopVerificationApproval{}, ErrInvalid
	}
	a := StopVerificationApproval{Request: r, IssuedAt: now.UTC(), ExpiresAt: now.UTC().Add(MaxLifetime)}
	data, err := a.signingBytes()
	if err != nil {
		return StopVerificationApproval{}, ErrInvalid
	}
	a.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, data))
	return a, nil
}

// VerifyStopVerification does not consume an attempt. The original owner
// must compare the retained challenge and spend its one slot under lock.
func VerifyStopVerification(public string, a StopVerificationApproval, want StopVerificationRequest, now time.Time) error {
	if !want.Valid() || a.Request != want || now.IsZero() || a.IssuedAt.IsZero() || a.IssuedAt.After(now) ||
		!now.Before(a.ExpiresAt) || !a.ExpiresAt.After(a.IssuedAt) || a.ExpiresAt.Sub(a.IssuedAt) > MaxLifetime {
		return ErrInvalid
	}
	key, err := base64.RawURLEncoding.DecodeString(public)
	if err != nil || len(key) != ed25519.PublicKeySize || base64.RawURLEncoding.EncodeToString(key) != public {
		return ErrInvalid
	}
	sig, err := base64.RawURLEncoding.DecodeString(a.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || base64.RawURLEncoding.EncodeToString(sig) != a.Signature {
		return ErrInvalid
	}
	data, err := a.signingBytes()
	if err != nil || !ed25519.Verify(key, data, sig) {
		return ErrInvalid
	}
	return nil
}
