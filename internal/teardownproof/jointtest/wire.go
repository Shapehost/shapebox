//go:build integration

// Package jointtest names messages exchanged only between disposable test
// binaries. The parent retains its signer and witness keys throughout.
package jointtest

import (
	"github.com/shapehost/shapebox/internal/hostruntime"
	"github.com/shapehost/shapebox/internal/teardownproof"
)

const Prefix = "JOINT "

type Qualification struct {
	Receipt        hostruntime.Receipt
	Public, NodeID string
}
type Start struct {
	Owner         hostruntime.RecoveryOwnerClaim
	CommandSHA256 string
	Restart       bool
	// Fork runs a snapshot capture and restore after the source stops.
	// Delete the fork, then its source, then the snapshot.
	Fork bool
	// Warm inserts discovery, suspend and resume before the source stop.
	Warm bool
}
type Stop struct{ OperationID string }
type Delete struct{ OperationID string }

type Review struct {
	PairedRefresh                  teardownproof.PairedRevalidation
	Revalidation                   teardownproof.Revalidation
	Signed                         teardownproof.SignedReview
	Actor, Challenge, ExportSHA256 string
	Snapshot                       uint64
	Key                            [32]byte
	Head                           teardownproof.AssignmentHead
	Witness                        []byte
}
type Challenge struct {
	Plan    *teardownproof.PairedPlan `json:",omitempty"`
	Nonce   [32]byte
	Refresh bool
}
type RefreshResponse struct {
	Observation teardownproof.Revalidation
	Signature   []byte
}
type PairedRefreshResponse struct {
	Observation teardownproof.PairedRevalidation
	Signature   []byte
}
type Response struct {
	Tip       teardownproof.AssignmentAnchor
	Signature []byte
}
type Done struct{ ExportSHA256 string }
