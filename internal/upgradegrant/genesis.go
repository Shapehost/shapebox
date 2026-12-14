package upgradegrant

import (
	"context"
	"time"
)

// GenesisEvidence is a scalar copy of an offline installation observation.
// It carries neither a signature nor authority. Only the trusted in-process
// verifier can establish its provenance. Never accept this from a request.
type GenesisEvidence struct {
	NodeID, InstallReceiptSHA256, ExecutionPublicKey, KeyID string
	GenerationSHA256, HeadSHA256                            string
	Sequence, CanonicalBytes                                int
	ObservedAt, CheckedAt, CertificateExpires               time.Time
}

// GenesisLease protects one observation with the installation lock. Use
// Context for every operation and check Evidence against independent pins
// before use. Cancellation invalidates the evidence. The owner must Close
// after all operations have stopped, even on cancellation. Closing never
// reports a transaction outcome. A detached evidence copy is insufficient.
type GenesisLease interface {
	Context() context.Context
	Evidence() (GenesisEvidence, bool)
	Close()
}
