package machines

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
)

const (
	assignmentIssuerDomain  = "shapebox/teardown-assignment-issuer/v1\x00"
	assignmentIssuerHeader  = len(assignmentIssuerDomain) + 4
	assignmentIssuerFixed   = assignmentIssuerHeader + 3*ed25519.SignatureSize
	maxAssignmentIssuerSize = assignmentIssuerFixed + 4<<20
)

// Check framing only. The issuer must independently verify each signature
// and its role against the original installation and approval statement.
func assignmentIssuerShape(inventory teardownSignedReview, approvals [2][]byte) bool {
	var zero [ed25519.SignatureSize]byte
	if len(inventory.Body) == 0 || len(inventory.Body) > 4<<20 ||
		len(inventory.Signature) != ed25519.SignatureSize || bytes.Equal(inventory.Signature, zero[:]) {
		return false
	}
	for _, sig := range approvals {
		if len(sig) != ed25519.SignatureSize || bytes.Equal(sig, zero[:]) || bytes.Equal(sig, inventory.Signature) {
			return false
		}
	}
	return !bytes.Equal(approvals[0], approvals[1])
}

// Retain the complete signed export and both approvals in administrator
// order. Keep the whole-file digest in independent custody.
func encodeAssignmentIssuerRecord(inventory teardownSignedReview, approvals [2][]byte) ([]byte, [32]byte, error) {
	if !assignmentIssuerShape(inventory, approvals) {
		return nil, [32]byte{}, ErrConflict
	}
	raw := make([]byte, 0, assignmentIssuerFixed+len(inventory.Body))
	raw = append(raw, assignmentIssuerDomain...)
	raw = binary.BigEndian.AppendUint32(raw, uint32(len(inventory.Body)))
	raw = append(raw, inventory.Body...)
	raw = append(raw, inventory.Signature...)
	raw = append(raw, approvals[0]...)
	raw = append(raw, approvals[1]...)
	return raw, sha256.Sum256(raw), nil
}

func decodeAssignmentIssuerRecord(raw []byte, pin [32]byte) (teardownSignedReview, [2][]byte, error) {
	if len(raw) <= assignmentIssuerFixed || len(raw) > maxAssignmentIssuerSize || pin == [32]byte{} ||
		sha256.Sum256(raw) != pin || !bytes.HasPrefix(raw, []byte(assignmentIssuerDomain)) ||
		binary.BigEndian.Uint32(raw[len(assignmentIssuerDomain):assignmentIssuerHeader]) != uint32(len(raw)-assignmentIssuerFixed) {
		return teardownSignedReview{}, [2][]byte{}, ErrConflict
	}
	end := len(raw) - 3*ed25519.SignatureSize
	signatures := raw[end:]
	inventory := teardownSignedReview{Body: raw[assignmentIssuerHeader:end], Signature: signatures[:ed25519.SignatureSize]}
	approvals := [2][]byte{signatures[ed25519.SignatureSize : 2*ed25519.SignatureSize], signatures[2*ed25519.SignatureSize:]}
	if !assignmentIssuerShape(inventory, approvals) {
		return teardownSignedReview{}, [2][]byte{}, ErrConflict
	}
	inventory.Body = bytes.Clone(inventory.Body)
	inventory.Signature = bytes.Clone(inventory.Signature)
	return inventory, [2][]byte{bytes.Clone(approvals[0]), bytes.Clone(approvals[1])}, nil
}
