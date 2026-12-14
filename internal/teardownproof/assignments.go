package teardownproof

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// Assignments is hashed separately from Claims. Only an independently
// authenticated source can provide the expected digest to the node.
type Assignments struct {
	Kind, NodeID, InstallPlanSHA256, GenerationSHA256 string
	Owners                                            []Assignment
}

const AssignmentsKind = "shapebox-teardown-ordinary-assignments-v1"

type Assignment struct {
	OwnerOperationID, ProjectID, MachineID, HeadOperationID, CommandSHA256 string
}

// SHA256 preserves owner order. Callers must establish scope and uniqueness.
func (a Assignments) SHA256() string {
	b, err := json.Marshal(a)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// AssignmentAnchor binds a witness's audit tip to one installation. Field
// order is part of the v1 signature. Never select this value from the export.
type AssignmentAnchor struct {
	NodeID, InstallPlanSHA256, GenerationSHA256 string
	Seq                                         int64
	Hash                                        [32]byte
}

// AssignmentHead travels only through independent authority observations.
// An unrelated audit event can advance the tip without changing the digest.
type AssignmentHead struct {
	Anchor            AssignmentAnchor
	AssignmentsSHA256 string
}

// WithinReviewLimit applies the v1 complete-chain bound without bringing a
// database driver into the node verifier. Both sides test the same limit.
func (a AssignmentAnchor) WithinReviewLimit() bool {
	return a.Seq >= 1 && a.Seq <= 16384
}
