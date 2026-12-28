package machines

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// SignTeardownApproval signs one export statement on the administrator's
// side. Supply the digest from an independent review, the authenticated
// actor and the public key from local custody. The signer receives the
// complete domain-separated statement and returns a detached signature.
func SignTeardownApproval(ctx context.Context, statement []byte, reviewedSHA256, actor string, key [32]byte, sign func(context.Context, []byte) ([]byte, error)) ([]byte, error) {
	if ctx == nil || assignmentReviewExpired(ctx) || sign == nil || len(statement) > 16<<10 {
		return nil, ErrUnauthorized
	}
	raw := bytes.Clone(statement)
	digest := sha256.Sum256(raw)
	payload, ok := bytes.CutPrefix(raw, []byte(teardownExportDomain))
	var request teardownApprovalStatement
	if !ok || reviewedSHA256 != hex.EncodeToString(digest[:]) || json.Unmarshal(payload, &request) != nil ||
		!request.Pins.valid() || request.AssignmentsSHA256 != "" && !commandHash.MatchString(request.AssignmentsSHA256) ||
		request.InventorySHA256 == [32]byte{} || request.SignatureSHA256 == [32]byte{} {
		return nil, ErrUnauthorized
	}
	p := request.Pins
	if !(actor == p.Scope.Actor && key == p.Keys[0] || actor == p.SecondAdmin && key == p.Keys[1]) {
		return nil, ErrUnauthorized
	}
	canonical, err := json.Marshal(request)
	if err != nil || !bytes.Equal(canonical, payload) || assignmentReviewExpired(ctx) {
		return nil, ErrUnauthorized
	}
	message := bytes.Clone(raw)
	sig, err := sign(ctx, message)
	if err != nil || len(sig) != ed25519.SignatureSize || assignmentReviewExpired(ctx) || !bytes.Equal(message, raw) {
		return nil, ErrUnauthorized
	}
	sig = bytes.Clone(sig)
	if !ed25519.Verify(key[:], raw, sig) || assignmentReviewExpired(ctx) {
		return nil, ErrUnauthorized
	}
	return sig, nil
}
