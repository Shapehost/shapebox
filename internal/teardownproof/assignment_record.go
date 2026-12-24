package teardownproof

import (
	"bytes"
	"crypto/sha256"
	"errors"
)

const assignmentRecordDomain = "shapebox/teardown-assignment-record/v1\x00"

// AssignmentRecordBytes covers the version header, commitment and ten pins.
const AssignmentRecordBytes = len(assignmentRecordDomain) + 11*sha256.Size

// EncodeAssignmentRecord retains only the commitment and fixed-width pins
// for an ordinary or mixed review. It conveys no freshness or apply authority.
func (r Revalidation) EncodeAssignmentRecord(plan AssignmentPlan) ([]byte, error) {
	pins, err := r.planPins(plan)
	if err != nil {
		return nil, err
	}
	commitment, err := r.PlanCommitment(plan)
	if err != nil {
		return nil, err
	}
	raw := append([]byte(assignmentRecordDomain), commitment[:]...)
	return append(raw, pins...), nil
}

// DecodeAssignmentRecord requires an independently retained SHA-256 digest
// of the entire record and the original observation. Bound the read before
// decoding and reject trailing bytes.
func (r Revalidation) DecodeAssignmentRecord(raw []byte, expected [32]byte) (AssignmentPlan, error) {
	if len(raw) != AssignmentRecordBytes || expected == [32]byte{} || sha256.Sum256(raw) != expected {
		return AssignmentPlan{}, errors.New("invalid assignment record pin")
	}
	var plan AssignmentPlan
	pins := raw[len(assignmentRecordDomain)+sha256.Size:]
	for _, field := range []*[32]byte{&plan.Plan, &plan.Signature, &plan.PlanFile, &plan.Intent, &plan.Complete,
		&plan.DataIdentity, &plan.Request, &plan.Graph, &plan.ResponseKey, &plan.Checkpoint} {
		*field = [32]byte(pins[:sha256.Size])
		pins = pins[sha256.Size:]
	}
	canonical, err := r.EncodeAssignmentRecord(plan)
	if err != nil || !bytes.Equal(raw, canonical) {
		return AssignmentPlan{}, errors.New("invalid assignment record binding")
	}
	return plan, nil
}
