package machines

import (
	"context"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// upgradeGenesis is independent evidence of the active installation, not
// a derivation from node_upgrade_heads. The private verifier must challenge
// both witnesses, authenticate complete.json, active execution trust and
// the empty journal, and preserve the installation lock through issuance.
// The supplied context must end if the protected observation ceases to hold.
type upgradeGenesis struct {
	proof     upgradegrant.GenesisEvidence
	lease     upgradegrant.GenesisLease
	protected context.Context
}

func (g upgradeGenesis) matches(req upgradeIssueRequest, h upgradeAppendHead) bool {
	p := g.proof
	return p.NodeID == req.NodeID && p.GenerationSHA256 == req.GenerationSHA256 &&
		p.InstallReceiptSHA256 == req.InstallSHA256 && h.InstallSHA256 == req.InstallSHA256 &&
		p.ExecutionPublicKey == h.PublicKey && p.KeyID == h.KeyID && p.HeadSHA256 == h.HeadSHA256 &&
		p.Sequence == 0 && p.CanonicalBytes == 0 && h.Sequence == 0 && h.CanonicalBytes == 0 &&
		h.HeadSHA256 == upgradeHistoryHash([]byte("linux_node_service_upgrade_issuer/v1\x00"+req.NodeID+req.InstallSHA256)) &&
		!p.ObservedAt.IsZero() && !p.CheckedAt.Before(p.ObservedAt) && p.CertificateExpires.After(p.CheckedAt.Add(30*time.Minute))
}

// The issuer acquires the lease outside SQL locks and releases it after
// commit or rollback, before any independent refresh. The implementation
// must derive its context from ctx and keep Evidence local and nonblocking.
func (s *Store) issueFirstUpgrade(ctx context.Context, actor, key, digest string, req upgradeIssueRequest, e upgradeIssueEvidence, target *upgradeReleaseTarget) ([]byte, error) {
	lease, err := e.VerifyGenesis(ctx)
	if lease != nil {
		defer lease.Close()
	}
	if err != nil {
		return nil, err
	}
	if lease == nil {
		return nil, ErrConflict
	}
	locked := lease.Context()
	if locked == nil || locked.Err() != nil || ctx.Err() != nil {
		return nil, ErrConflict
	}
	end, ok := locked.Deadline()
	limit, bounded := ctx.Deadline()
	if !ok || !bounded || end.After(limit) || !time.Now().Before(end) {
		return nil, ErrConflict
	}
	// Enforce both cancellations even for an adapter that copied the
	// deadline while dropping cancellation from the original caller.
	txCtx, cancel := context.WithDeadline(ctx, end)
	defer cancel()
	stop := context.AfterFunc(locked, cancel)
	defer stop()
	proof, ok := lease.Evidence()
	g := upgradeGenesis{proof, lease, locked}
	if !ok || !g.matches(req, e.Head) || !g.live(txCtx) {
		return nil, ErrConflict
	}
	return s.issueUpgradeTx(txCtx, actor, key, digest, req, e, target, &g)
}

func (g upgradeGenesis) live(ctx context.Context) bool {
	end, bounded := ctx.Deadline()
	return bounded && time.Now().Before(end) && ctx.Err() == nil && g.protected.Err() == nil
}

func (g upgradeGenesis) current(ctx context.Context, now time.Time) bool {
	p, ok := g.lease.Evidence()
	return ok && g.live(ctx) && p == g.proof && !now.Before(p.CheckedAt) && now.Before(g.reviewUntil())
}

func (g upgradeGenesis) reviewUntil() time.Time {
	end := g.proof.ObservedAt.Add(30 * time.Second)
	if limit := g.proof.CertificateExpires.Add(-30 * time.Minute); limit.Before(end) {
		return limit
	}
	return end
}

// registerGenesis never commits separately. Any failed first issuance
// rolls back this insertion along with the envelope, outcome and audit.
func (l upgradeMaintenanceLock) registerGenesis(ctx context.Context, g upgradeGenesis) error {
	if err := checkUpgradeIntegrity(ctx, l.tx); err != nil {
		return err
	}
	_, err := l.tx.ExecContext(ctx, `INSERT INTO node_upgrade_heads(node_id,install_receipt_sha256,key_id,head_sha256)
 VALUES($1,decode($2,'hex'),decode($3,'hex'),decode($4,'hex'))`, l.node, g.proof.InstallReceiptSHA256, g.proof.KeyID, g.proof.HeadSHA256)
	return err
}
