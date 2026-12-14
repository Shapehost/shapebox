package hostruntime

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/shapehost/shapebox/internal/checkpoint"
)

// suspendReceiptProof is an offline comparison against evidence obtained
// independently of the candidate. A v1 journal cannot supply a missing pin.
// Success neither establishes live state nor authorizes a journal write.
type suspendReceiptProof struct {
	Original       SuspendCommand
	Runtime        checkpoint.RuntimeIdentity
	Owner          checkpoint.Ownership
	ExpectedSHA256 string
}

func (p suspendReceiptProof) verify(raw []byte) error {
	// Match the journal reader's bound and writeExclusiveAt's exact JSON.
	if len(raw) == 0 || len(raw) > 65536 || !digestPattern.MatchString(p.ExpectedSHA256) {
		return ErrRecoveryRequired
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != p.ExpectedSHA256 {
		return ErrRecoveryRequired
	}
	var r SuspendResult
	if decode(raw, &r) != nil || !r.ValidFor(p.Original) {
		return ErrRecoveryRequired
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ErrRecoveryRequired
	}
	o := p.Owner
	if o.Version != 1 || o.Revision != 1 || o.Phase != "source_exited" ||
		!o.ValidFor(r.Manifest) || o.SourceExit == nil || *o.SourceExit != r.SourceExit ||
		r.SourceExit.Runtime != p.Runtime {
		return ErrRecoveryRequired
	}
	// SuspendResult.ValidFor checks only the shape of the exit digest.
	exitDigest := snapshotHash(struct {
		Manifest string
		Runtime  checkpoint.RuntimeIdentity
		ExitedAt time.Time
	}{r.Manifest.SHA256(), p.Runtime, r.SourceExit.ExitedAt})
	if r.SourceExit.ReceiptSHA256 != exitDigest {
		return ErrRecoveryRequired
	}
	return nil
}
