package serviceinstall

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shapehost/shapebox/internal/upgradegrant"
)

// Transfer exclusive ownership of an already held installer lock and its
// pinned DATA scanner. Its owner must cancel the parent context on loss
// of protection. No external lock provider is configured here.
type upgradeGenesisLock struct {
	claimed atomic.Bool
	scan    upgradeScanner
	release func()
}

type upgradeGenesisLease struct {
	ctx     context.Context
	cancel  context.CancelFunc
	release func()
	once    sync.Once
	proof   upgradegrant.GenesisEvidence
	clock   func() time.Time // trusted, local and nonblocking
	limit   time.Time
	mu      sync.Mutex
	last    time.Time
}

// leaseGenesis consumes the lock even on refusal. One budget covers the
// challenged review and subsequent use. Never renew a completed review.
func (w upgradeIssuerWitness) leaseGenesis(parent context.Context, lock *upgradeGenesisLock, s upgradeCurrentSource, pin upgradeGenesisPin, rows []string, probe upgradeGenesisProbe) (upgradegrant.GenesisLease, error) {
	if lock == nil || lock.release == nil || !lock.claimed.CompareAndSwap(false, true) {
		return nil, ErrRecoveryRequired
	}
	if upgradeReviewExpired(parent) {
		lock.release()
		return nil, ErrRecoveryRequired
	}
	if _, bounded := parent.Deadline(); !bounded {
		lock.release()
		return nil, ErrRecoveryRequired
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	l := &upgradeGenesisLease{ctx: ctx, cancel: cancel, release: lock.release, clock: probe.Clock}
	transferred := false
	defer func() {
		if !transferred {
			l.Close()
		}
	}()
	g, err := w.verifyGenesis(ctx, s, lock.scan, pin, rows, probe)
	if err != nil || upgradeReviewExpired(ctx) {
		return nil, ErrRecoveryRequired
	}
	l.proof = upgradegrant.GenesisEvidence{
		NodeID: g.NodeID, InstallReceiptSHA256: g.InstallReceiptSHA256, ExecutionPublicKey: g.ExecutionPublicKey, KeyID: g.KeyID,
		GenerationSHA256: g.GenerationSHA256, HeadSHA256: g.Head.SHA256, Sequence: g.Head.Count, CanonicalBytes: 0,
		ObservedAt: g.ObservedAt, CheckedAt: g.CheckedAt, CertificateExpires: g.CertificateExpires,
	}
	l.last = g.CheckedAt
	l.limit = g.ObservedAt.Add(30 * time.Second)
	if limit := g.CertificateExpires.Add(-30 * time.Minute); limit.Before(l.limit) {
		l.limit = limit
	}
	// A verifier with exactly thirty minutes left on its certificate has
	// no remaining transfer window. Account for time spent reading the
	// trusted clock before setting the consumer deadline.
	start := time.Now()
	if _, ok := l.Evidence(); !ok {
		return nil, ErrRecoveryRequired
	}
	until := start.Add(l.limit.Sub(l.last))
	bounded, stop := context.WithDeadline(ctx, until)
	l.ctx = bounded
	l.cancel = func() { stop(); cancel() }
	if upgradeReviewExpired(bounded) {
		return nil, ErrRecoveryRequired
	}
	transferred = true
	return l, nil
}

func (l *upgradeGenesisLease) Context() context.Context { return l.ctx }

func (l *upgradeGenesisLease) Evidence() (upgradegrant.GenesisEvidence, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var zero upgradegrant.GenesisEvidence
	if upgradeReviewExpired(l.ctx) {
		l.cancel()
		return zero, false
	}
	now := l.clock().UTC()
	if now.Before(l.last) || !now.Before(l.limit) || upgradeReviewExpired(l.ctx) {
		l.cancel()
		return zero, false
	}
	l.last = now
	return l.proof, true
}

func (l *upgradeGenesisLease) Close() {
	l.once.Do(func() {
		l.cancel()
		l.release()
	})
}
