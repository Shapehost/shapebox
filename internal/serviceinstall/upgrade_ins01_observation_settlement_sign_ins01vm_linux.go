//go:build linux && integration && ins01vm && ins01cycle && ins01eligible && ins01launch

package serviceinstall

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"sync/atomic"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Use the complete retained journal for the original installation prefix.
// Its one successor is always verified by a second, exhaustive DATA scan.
func (r *ins01SettlementReview) prefix(snap upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
	j := interruptedJournal{upgradeJournalSnapshot: r.journal}
	h, err := j.settledPrefix(snap, r.authority.report.InstallSHA256, verify)
	if err != nil || len(h.Attempts) != 0 {
		return nil, ErrRecoveryRequired
	}
	return consumedUpgradeAuthorizations(h, snap.HeadSHA256)
}

func (r *ins01SettlementReview) successor(snap upgradeSnapshot, verify verifyUpgradeRecords) (upgradeConsumption, error) {
	if snap.HeadSHA256 != r.in.ReceiptSHA256 {
		return nil, ErrRecoveryRequired
	}
	pins := upgradeJournalPins{snap.InstallIntentSHA256, snap.InstallReceiptSHA256, snap.HeadSHA256}
	used, _, err := replayUpgradeJournal(r.in.Data, pins, verify, nil, r.journal)
	if err != nil || len(used) != 1 {
		return nil, ErrRecoveryRequired
	}
	return used, nil
}

// Grant only the reviewed successor to the private signing operation.
// The signer calls this after its full independent history and audit
// review. No transport can supply an arbitrary message or request a retry.
func (r *ins01SettlementReview) signOnce(snapshot upgradeSnapshot) func(context.Context, []byte) ([]byte, error) {
	var used atomic.Bool
	return func(ctx context.Context, msg []byte) ([]byte, error) {
		raw, err := json.Marshal(snapshot)
		if !used.CompareAndSwap(false, true) || err != nil || !bytes.Equal(msg, append([]byte(upgradeSnapshotDomain), raw...)) ||
			snapshot.HeadSHA256 != r.in.ReceiptSHA256 || !r.original(ctx) || !r.recheck(ctx) {
			return nil, ErrRecoveryRequired
		}
		a := r.authority
		var sig []byte
		a.mu.Lock()
		if a.liveLocked(ctx) && len(a.inventoryKey) == ed25519.PrivateKeySize {
			sig = ed25519.Sign(a.inventoryKey, msg)
		}
		a.mu.Unlock()
		if len(sig) != ed25519.SignatureSize || !r.intact(ctx) || !r.original(ctx) {
			return nil, ErrRecoveryRequired
		}
		return sig, nil
	}
}

func (r *ins01SettlementReview) reviewAndPromote(ctx context.Context, files upgradeFormFiles) (string, error) {
	in, s := r.in, r.input.catalog
	modern := modernRollbackReview{
		source: s.modernSource(s.Initial.ManifestSHA256), observe: r.observe,
		operator: r.operator, selector: upgradegrant.ReadRollbackSelector,
	}
	live := runningReportReview{r.running, r.generation}
	p, err := r.input.witness.proposeModernRollbackLocked(ctx, in.Data, in.Roots.opt, s, r.input.prior, r.input.rows,
		in.Reviewed, r.evidence.historical, files, modern, in.ReceiptSHA256, in.Generation, live, r.anchor)
	if err != nil || p.previous != r.anchor || p.snapshot.HeadSHA256 != in.ReceiptSHA256 ||
		len(p.proofs) != 1 || p.proofs[0] != r.evidence.historical || !r.original(ctx) || !r.intact(ctx) {
		return "", ErrRecoveryRequired
	}

	signer := rollbackSnapshotSigner{
		operator: r.operator, issuerPrefix: r.input.prior, rows: r.input.rows, fetchIssuer: r.input.witness.Fetch,
		prior: upgradeCurrentResponder{catalog: s, issuer: r.input.witness.Key, latest: r.anchor,
			observe: r.predecessor, scan: r.prefix, sign: r.signOnce(p.snapshot)},
		scan: r.successor, observe: r.observe,
	}
	retained, err := r.operator(ctx)
	if err != nil {
		return "", ErrRecoveryRequired
	}
	signer, err = signer.withRollbackAudit(ctx, in.DB, in.Audit, retained)
	if err != nil || !r.intact(ctx) {
		return "", ErrRecoveryRequired
	}
	signed, err := signer.signRollback(ctx, p)
	if err != nil || !r.intact(ctx) {
		return "", ErrRecoveryRequired
	}
	return r.promote(ctx, signer, signed, r.intact, r.recheck)
}
