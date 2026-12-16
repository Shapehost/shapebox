package teardownproof

import "errors"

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
	if plan.ResponseKey == r.InventoryKey {
		return nil, errors.New("shared inventory and response key")
	}
	msg := []byte("shapebox/teardown-paired-plan/v1\x00")
	for _, pin := range [][32]byte{plan.Plan, plan.Signature, plan.PlanFile, plan.Intent, plan.Complete,
		plan.DataIdentity, plan.Request, plan.Graph, plan.ResponseKey} {
		if pin == [32]byte{} {
			return nil, errors.New("missing paired plan pin")
		}
		msg = append(msg, pin[:]...)
	}
	return append(msg, observation...), nil
}
