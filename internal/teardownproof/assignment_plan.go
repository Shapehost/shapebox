package teardownproof

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
)

// AssignmentPlan binds an ordinary or mixed review to its original
// installation, signed export, workspace and retained assignment history.
// Checkpoint hashes the exact canonical successor, including its projection.
// ResponseKey is an independent Ed25519 public key. All other pins are SHA-256.
type AssignmentPlan struct {
	Plan, Signature, PlanFile, Intent, Complete, DataIdentity, Request, Graph, ResponseKey, Checkpoint [32]byte
}

// PlanMessage binds a fresh observation to all ten fixed-width pins in
// declaration order. It cannot extend the approved window or authorize apply.
func (r Revalidation) PlanMessage(plan AssignmentPlan, nonce [32]byte) ([]byte, error) {
	return r.assignmentMessage("shapebox/teardown-assignment-plan/v1\x00", plan, nonce)
}

// PreApplyMessage binds a fresh observation of the same retained plan to
// a distinct purpose. It never grants authority to change the installation.
func (r Revalidation) PreApplyMessage(plan AssignmentPlan, nonce [32]byte) ([]byte, error) {
	return r.assignmentMessage("shapebox/teardown-assignment-pre-apply/v1\x00", plan, nonce)
}

func (r Revalidation) assignmentMessage(domain string, plan AssignmentPlan, nonce [32]byte) ([]byte, error) {
	pins, err := r.planPins(plan)
	if err != nil {
		return nil, err
	}
	observation, err := r.message(nonce)
	if err != nil {
		return nil, err
	}
	msg := append([]byte(domain), pins...)
	return append(msg, observation...), nil
}

// PlanCommitment identifies the retained plan and observation for custody
// comparison. It carries no nonce and cannot establish freshness.
func (r Revalidation) PlanCommitment(plan AssignmentPlan) ([32]byte, error) {
	pins, err := r.planPins(plan)
	if err != nil {
		return [32]byte{}, err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return [32]byte{}, err
	}
	msg := append([]byte("shapebox/teardown-assignment-commitment/v1\x00"), pins...)
	return sha256.Sum256(append(msg, raw...)), nil
}

func (r Revalidation) planPins(plan AssignmentPlan) ([]byte, error) {
	checkpoint, err := r.checkedCheckpoint()
	if err != nil || sha256.Sum256(checkpoint) != plan.Checkpoint {
		return nil, errAssignmentCheckpoint
	}
	if plan.ResponseKey == r.InventoryKey {
		return nil, errors.New("shared inventory and response key")
	}
	var msg []byte
	for _, pin := range [][32]byte{plan.Plan, plan.Signature, plan.PlanFile, plan.Intent, plan.Complete,
		plan.DataIdentity, plan.Request, plan.Graph, plan.ResponseKey, plan.Checkpoint} {
		if pin == [32]byte{} {
			return nil, errors.New("missing assignment plan pin")
		}
		msg = append(msg, pin[:]...)
	}
	return msg, nil
}
