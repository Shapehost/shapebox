package teardownproof

import (
	"encoding/json"
	"errors"
)

// PairedRevalidation binds a paired-only inventory to its witnessed export
// event. There are no ordinary assignments in this protocol. The verifier
// independently pins every field and the response verification key.
type PairedRevalidation struct {
	Actor, SecondAdmin, NodeID                           string
	InstallPlanSHA256, GenerationSHA256, Challenge       string
	ExportSHA256, ApprovalSHA256                         string
	QualificationChallengeID, QualificationReceiptSHA256 string
	Snapshot                                             uint64
	IssuedAt, ExpiresAt                                  int64
	InventoryKey                                         [32]byte
	Successor                                            AssignmentAnchor
}

const pairedHistoryDomain = "shapebox/teardown-paired-revalidation/v1\x00"

// Message binds the original inventory window and audit successor to a
// fresh verifier nonce. A response cannot extend that window or grant apply.
func (r PairedRevalidation) Message(nonce [32]byte) ([]byte, error) {
	if nonce == [32]byte{} || !r.valid() {
		return nil, errors.New("invalid paired inventory revalidation")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	prefix := append([]byte(pairedHistoryDomain), nonce[:]...)
	return append(prefix, raw...), nil
}

func (r PairedRevalidation) valid() bool {
	a := r.Successor
	if !checkpointNodeID.MatchString(a.NodeID) || !hexDigest.MatchString(a.InstallPlanSHA256) ||
		!hexDigest.MatchString(a.GenerationSHA256) || !a.WithinReviewLimit() || a.Seq < 2 || a.Hash == [32]byte{} ||
		!checkpointNodeID.MatchString(r.Actor) || !checkpointNodeID.MatchString(r.SecondAdmin) ||
		r.Actor == r.SecondAdmin || r.NodeID != a.NodeID || r.InstallPlanSHA256 != a.InstallPlanSHA256 || r.GenerationSHA256 != a.GenerationSHA256 ||
		!hexDigest.MatchString(r.Challenge) || !hexDigest.MatchString(r.ExportSHA256) || !hexDigest.MatchString(r.ApprovalSHA256) ||
		!inventoryID.MatchString(r.QualificationChallengeID) || !hexDigest.MatchString(r.QualificationReceiptSHA256) ||
		r.Snapshot == 0 || r.IssuedAt <= 0 || r.ExpiresAt <= r.IssuedAt || r.ExpiresAt-r.IssuedAt > 300 || r.InventoryKey == [32]byte{} {
		return false
	}
	return true
}
