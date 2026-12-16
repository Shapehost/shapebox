package teardownproof

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
)

// PairedPlan binds the canonical teardown plan, inventory signature, original
// installation and workspace to one paired review. All fields are SHA-256
// digests except ResponseKey, the independently pinned Ed25519 public key.
// PlanFile is the original installation plan file digest.
type PairedPlan struct {
	Plan, Signature, PlanFile, Intent, Complete, DataIdentity, Request, Graph, ResponseKey [32]byte
}

// PlanMessage prefixes the complete nonce-bound paired observation with
// a distinct domain and nine fixed-width fields in wire order. A successful
// check does not extend the inventory lifetime or authorize mutation.
func (r PairedRevalidation) PlanMessage(plan PairedPlan, nonce [32]byte) ([]byte, error) {
	observation, err := r.Message(nonce)
	if err != nil {
		return nil, err
	}
	pins, err := r.planPins(plan)
	if err != nil {
		return nil, err
	}
	msg := append([]byte("shapebox/teardown-paired-plan/v1\x00"), pins...)
	return append(msg, observation...), nil
}

// PlanCommitment binds a stored candidate to the expected observation.
// It contains no challenge and is never a signature or freshness proof.
func (r PairedRevalidation) PlanCommitment(plan PairedPlan) ([32]byte, error) {
	if !r.valid() {
		return [32]byte{}, errors.New("invalid paired observation")
	}
	pins, err := r.planPins(plan)
	if err != nil {
		return [32]byte{}, err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return [32]byte{}, err
	}
	msg := append([]byte("shapebox/teardown-paired-commitment/v1\x00"), pins...)
	return sha256.Sum256(append(msg, raw...)), nil
}

func (r PairedRevalidation) planPins(plan PairedPlan) ([]byte, error) {
	if plan.ResponseKey == r.InventoryKey {
		return nil, errors.New("shared inventory and response key")
	}
	var msg []byte
	for _, pin := range [][32]byte{plan.Plan, plan.Signature, plan.PlanFile, plan.Intent, plan.Complete,
		plan.DataIdentity, plan.Request, plan.Graph, plan.ResponseKey} {
		if pin == [32]byte{} {
			return nil, errors.New("missing paired plan pin")
		}
		msg = append(msg, pin[:]...)
	}
	return msg, nil
}
