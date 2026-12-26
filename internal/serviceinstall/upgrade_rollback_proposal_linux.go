package serviceinstall

import (
	"context"
	"os"
	"slices"
)

// The caller holds DATA and excludes service changes throughout. The supplied
// latest digest covers both the prior signed envelope and its ordered proofs.
func (w upgradeIssuerWitness) proposeRollbackLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, files upgradeFormFiles, source legacyNodeSource, digest, generation string, live runningReportReview, latest string) (rollbackSnapshotProposal, error) {
	if source != s.rollbackSource {
		return rollbackSnapshotProposal{}, ErrRecoveryRequired
	}
	return w.proposeReviewedRollbackLocked(ctx, data, opt, s, prior, rows, reviewed, historical, files, digest, latest, rollbackReview{source: source, generation: generation, live: live})
}

// A rollback from a compatible source requires both independent restart
// observations. Never retry a failed modern review through the legacy path.
func (w upgradeIssuerWitness) proposeModernRollbackLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, files upgradeFormFiles, modern modernRollbackReview, digest, generation string, live runningReportReview, latest string) (rollbackSnapshotProposal, error) {
	return w.proposeReviewedRollbackLocked(ctx, data, opt, s, prior, rows, reviewed, historical, files, digest, latest, rollbackReview{modern: &modern, generation: generation, live: live})
}

func (w upgradeIssuerWitness) proposeReviewedRollbackLocked(ctx context.Context, data, opt *os.File, s upgradeCurrentSource, prior upgradeIssuerHead, rows []string, reviewed, historical string, files upgradeFormFiles, digest, latest string, rollback rollbackReview) (rollbackSnapshotProposal, error) {
	var zero, next rollbackSnapshotProposal
	if !validHash(latest) || s.Fetch == nil || s.firstReportSHA256 != "" || !s.boundedPins() {
		return zero, ErrRecoveryRequired
	}
	s = s.clonePins()
	// Bind every challenge in the issuance and interruption checks to the
	// custodian's pin, even if an old head reappears at the final read.
	fetch := s.Fetch
	s.Fetch = func(step context.Context, node string, nonce [32]byte) (upgradeCurrentReply, error) {
		r, err := fetch(step, node, nonce)
		if err != nil || !r.bounded() || r.digest() != latest {
			return upgradeCurrentReply{}, ErrRecoveryRequired
		}
		return r, nil
	}
	// Run before the final process, file, lock, revocation and journal rechecks.
	rollback.finish = func(step context.Context) error {
		current, _, err := s.current(step)
		if err != nil {
			return ErrRecoveryRequired
		}
		inv := upgradeInventory{NodeID: s.NodeID, Witness: s.Witness, LatestSHA256: hash([]byte(current.Envelope))}
		snapshot, err := inv.authenticate([]byte(current.Envelope))
		if err != nil || snapshot.HeadSHA256 == digest {
			return ErrRecoveryRequired
		}
		snapshot.HeadSHA256 = digest
		current.Proofs = append(slices.Clip(current.Proofs), historical)
		if !current.bounded() {
			return ErrRecoveryRequired
		}
		history, err := s.replaySnapshot(step, snapshot, current.Proofs, upgradeJournalScanner(data))
		if err != nil || history.pins.restoredGeneration != rollback.generation {
			return ErrRecoveryRequired
		}
		next = rollbackSnapshotProposal{previous: latest, snapshot: snapshot, proofs: current.Proofs}
		return nil
	}
	if _, err := w.checkRollbackLocked(ctx, data, opt, s, prior, rows, reviewed, historical, files, digest, &rollback); err != nil || next.previous == "" {
		return zero, ErrRecoveryRequired
	}
	return next, nil
}
