//go:build integration

// Package jointtest names messages exchanged only between disposable test
// binaries. The parent retains its signer and witness keys throughout.
package jointtest

import (
	"time"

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
	// ProbeOnly ends the cold comparison after the first reopened plan.
	ProbeOnly bool
}
type Stop struct{ OperationID string }
type Delete struct{ OperationID string }

type Review struct {
	Qualified                      *teardownproof.QualifiedClient `json:",omitempty"`
	PairedRefresh                  teardownproof.PairedRevalidation
	Revalidation                   teardownproof.Revalidation
	Signed                         teardownproof.SignedReview
	Actor, Challenge, ExportSHA256 string
	Snapshot                       uint64
	Key                            [32]byte
	Head                           teardownproof.AssignmentHead
	Witness                        []byte
}

// OrdinaryBaseline precedes receipt of the signed export.
type OrdinaryBaseline struct {
	Plan, Request, Graph [32]byte
}
type OrdinaryChallenge struct {
	Nonce [32]byte
	Plan  teardownproof.AssignmentPlan
}
type Challenge struct {
	Purpose   teardownproof.QualifiedPurpose `json:",omitempty"`
	Qualified *teardownproof.QualifiedClient `json:",omitempty"`
	Plan      *teardownproof.PairedPlan      `json:",omitempty"`
	Nonce     [32]byte
	Refresh   bool
}

// MatchesPurpose checks the issuer's independently selected step. Plain
// history walks and unqualified plans carry no qualified purpose.
func (c Challenge) MatchesPurpose(want teardownproof.QualifiedPurpose) bool {
	if c.Purpose != want {
		return false
	}
	switch want {
	case "":
		return c.Qualified == nil
	case teardownproof.QualifiedReview, teardownproof.QualifiedPreApply:
		return c.Refresh && c.Plan != nil && c.Qualified != nil
	default:
		return false
	}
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

// Issued contains only the public enrollment response. The ticket stays
// with the PostgreSQL supervisor and the private key stays in Linux.
type Issued struct {
	NodeID         string    `json:"node_id"`
	Pool           string    `json:"pool"`
	CertificatePEM string    `json:"certificate_pem"`
	CAPEM          string    `json:"ca_pem"`
	ExpiresAt      time.Time `json:"expires_at"`
}

type ClientPin struct {
	NodeID           string
	Certificate, CSR [32]byte
}

// CommandRequest identifies a verified loopback peer at delivery, receipt
// and restart. Only public identifiers cross the process boundary.
type CommandRequest struct {
	Action                     string
	Certificate                [32]byte
	OperationID, CommandSHA256 string
}

// QualificationCall carries the verified mTLS peer and the original POST
// across the fixture pipe. The SQL supervisor validates each phase.
type QualificationCall struct {
	Certificate [32]byte
	Path        string
	Body        []byte
}

// FreshReview precedes the nonce challenge for the service-written identity.
type FreshReview struct {
	Record, Commitment [32]byte
	Plan               teardownproof.PairedPlan
}

// Sent only by the isolated comparator after it verifies the original
// pre-apply descriptor and exclusive lock. This is a synchronization
// point for the fixture, never a remote attestation of lock ownership.
type LockedServiceReview struct {
	Installation teardownproof.Installation
	Record       [32]byte
}

// ServiceTransport selects the fixture path once before service review.
type ServiceTransport struct{ Direct bool }

// Exchange opaque TLS bytes until server EOF, then acknowledge the
// signature received by the reaped client. Never send private keys.
type ServiceFrame struct {
	Data []byte
	Done bool
}
