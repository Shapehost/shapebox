package teardownproof

import (
	"encoding/json"
	"errors"
)

// Revalidation is a positive, read-only observation of one approved
// ordinary or mixed inventory. The consumer independently pins every field
// and the verification key. No historical response grants future authority.
type Revalidation struct {
	Actor, SecondAdmin, NodeID                           string
	InstallPlanSHA256, GenerationSHA256, Challenge       string
	ExportSHA256, ApprovalSHA256                         string
	QualificationChallengeID, QualificationReceiptSHA256 string
	Snapshot                                             uint64
	IssuedAt, ExpiresAt                                  int64
	InventoryKey                                         [32]byte
	Successor                                            AssignmentHead
}

// Message binds one fresh, verifier-chosen nonce to the exact observation.
// The times belong to the original inventory. This cannot extend its life.
func (r Revalidation) Message(nonce [32]byte) ([]byte, error) {
	if _, err := r.checkedCheckpoint(); err != nil {
		return nil, err
	}
	return r.message(nonce)
}

func (r Revalidation) checkedCheckpoint() ([]byte, error) {
	a := r.Successor.Anchor
	checkpoint, err := encodeAssignmentCheckpoint(r.Successor)
	if err != nil || a.Seq < 2 ||
		!checkpointNodeID.MatchString(r.Actor) || !checkpointNodeID.MatchString(r.SecondAdmin) ||
		r.Actor == r.SecondAdmin || r.NodeID != a.NodeID || r.InstallPlanSHA256 != a.InstallPlanSHA256 || r.GenerationSHA256 != a.GenerationSHA256 ||
		!hexDigest.MatchString(r.Challenge) || !hexDigest.MatchString(r.ExportSHA256) || !hexDigest.MatchString(r.ApprovalSHA256) ||
		!inventoryID.MatchString(r.QualificationChallengeID) || !hexDigest.MatchString(r.QualificationReceiptSHA256) ||
		r.Snapshot == 0 || r.IssuedAt <= 0 || r.ExpiresAt <= r.IssuedAt || r.ExpiresAt-r.IssuedAt > 300 || r.InventoryKey == [32]byte{} {
		return nil, errors.New("invalid inventory revalidation")
	}
	return checkpoint, nil
}

// Call only after checkedCheckpoint has validated the observation.
func (r Revalidation) message(nonce [32]byte) ([]byte, error) {
	if nonce == [32]byte{} {
		return nil, errors.New("invalid inventory revalidation")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	prefix := append([]byte("shapebox/teardown-revalidation/v1\x00"), nonce[:]...)
	return append(prefix, raw...), nil
}
