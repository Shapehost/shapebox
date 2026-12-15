// Package teardownproof defines the common offline inventory wire format.
// A value has no authority without independent signature, scope, freshness
// and local evidence verification. Field order is part of the signed JSON.
package teardownproof

import "github.com/shapehost/shapebox/internal/hostruntime"

const Kind = "shapebox-offline-teardown-inventory-v2"

type Claims struct {
	Kind, Actor, NodeID, InstallPlanSHA256, Challenge    string
	QualificationChallengeID, QualificationReceiptSHA256 string
	Snapshot                                             uint64
	IssuedAt, ExpiresAt                                  int64 // Unix seconds
	Generation                                           hostruntime.HostGeneration
	Machines                                             []Machine
	Paired                                               *Paired `json:",omitempty"`
}

type Machine struct {
	NodeID, InstallPlanSHA256    string
	Deleted, ReservationReleased bool
	Evidence                     Terminal
}

// These are projections of independently verified histories. HeadOperationID
// can be a resumed operation, but never replaces the original disk owner.
type Terminal struct {
	Owner                                                       hostruntime.RecoveryOwnerClaim
	HeadOperationID, GenerationSHA256, StopSHA256, DeleteSHA256 string
}

// Separate from the request. The command hashes bind each pair to its
// capture source, generation and deletion operation.
type Paired struct {
	Version   int
	Snapshots []Snapshot
	Restores  []hostruntime.RecoveryRestoreBinding
}

type Snapshot struct {
	Binding                     hostruntime.RecoverySnapshotBinding
	CaptureSHA256, DeleteSHA256 string
}

// SignedReview carries the exact reviewed Claims bytes and their Ed25519
// signature. Deliver the trusted scope and assignment checkpoint separately.
// This value grants no authority to alter a node or its retained evidence.
type SignedReview struct {
	Body, Signature []byte
}
