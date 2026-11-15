package executiongrant

import (
	"crypto/ed25519"
	"encoding/base64"
	"time"
)

const ExecRetirementScope = "linux_guest_exec_retirement"

// ExecOperationID carries a retirement ID only under this distinct signed scope.
func (s *Signer) SignExecRetirement(hash, node, generation, owner, retirementID string, now time.Time) (Grant, error) {
	g, e := s.SignExec(hash, node, generation, owner, retirementID, now)
	if e != nil {
		return g, e
	}
	g.Payload.Scope = ExecRetirementScope
	g.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, signingBytes(g.Payload)))
	return g, nil
}
func VerifyExecRetirementFor(public string, g Grant, hash, node, generation, owner, retirementID string, now time.Time) error {
	if e := Verify(public, g, now); e != nil {
		return e
	}
	p := g.Payload
	if p.Scope != ExecRetirementScope || p.ExecOperationID != retirementID || p.CommandSHA256 != hash || p.NodeID != node || p.NodeGenerationSHA256 != generation || p.OperationID != owner {
		return ErrInvalid
	}
	return nil
}
