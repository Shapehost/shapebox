package serviceinstall

import (
	"context"
	"sync"
	"sync/atomic"
)

// The independent service owner must keep exclusion in force through
// retirement and close lost irrevocably on any break. A plan or a local
// process observation alone cannot supply this grant.
type upgradeLaunchGrant struct {
	scope upgradeLaunchScope
	lost  <-chan struct{}
	check func(context.Context) error
	used  atomic.Bool
}

type installedLifetime struct {
	ctx, forward        context.Context
	cancel, stopForward context.CancelFunc
	scope               upgradeLaunchScope
	lost                <-chan struct{}
	check               func(context.Context) error
	done                chan struct{}
	mu                  sync.Mutex
	started, running    bool
}

// The caller derives scope independently from the authenticated proposal.
func newInstalledLifetime(owner context.Context, scope upgradeLaunchScope, grant *upgradeLaunchGrant) (*installedLifetime, error) {
	end, ok := supervisorDeadline(owner, scope.reviewed, scope.boot)
	if !ok || end.Before(scope.until) || !scope.until.Equal(scope.forward.Add(upgradeCleanupGrace)) ||
		grant == nil || grant.scope != scope || grant.check == nil || grant.lost == nil || !grant.used.CompareAndSwap(false, true) {
		return nil, ErrRecoveryRequired
	}
	ctx, cancel := upgradeChildLifetime(owner, scope.forward)
	forward, stop := context.WithDeadline(ctx, scope.forward)
	l := &installedLifetime{ctx: ctx, forward: forward, cancel: cancel, stopForward: stop, scope: scope, lost: grant.lost, check: grant.check, done: make(chan struct{})}
	// Revocation cannot wait for an observation, an owner check or Wait.
	go func() {
		defer close(l.done)
		select {
		case <-l.lost:
			cancel()
		case <-ctx.Done():
		}
	}()
	if l.intact(forward) != nil {
		l.Close()
		return nil, ErrRecoveryRequired
	}
	return l, nil
}

func (l *installedLifetime) live() bool {
	select {
	case <-l.lost:
		l.cancel()
		return false
	default:
		return !upgradeReviewExpired(l.ctx)
	}
}

func (l *installedLifetime) intact(step context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.live() || upgradeReviewExpired(step) {
		return ErrRecoveryRequired
	}
	// Owner checks have the cleanup lifetime. Expiry of a shorter stage
	// must not be interpreted as loss of the underlying service lease.
	if l.check(l.ctx) != nil {
		l.cancel()
		return ErrRecoveryRequired
	}
	if !l.live() || upgradeReviewExpired(step) {
		return ErrRecoveryRequired
	}
	return nil
}

func (l *installedLifetime) acceptsObservation(ctx context.Context, reviewed, plan, observation string) bool {
	if l == nil || ctx != l.forward || upgradeReviewExpired(ctx) {
		return false
	}
	scope, err := installedLaunchScope(reviewed, plan, observation, l.scope.forward)
	return err == nil && scope == l.scope && l.intact(ctx) == nil
}

func (l *installedLifetime) guard(step context.Context, action func(context.Context) error) error {
	if l.intact(step) != nil || action(step) != nil || l.intact(step) != nil {
		return ErrRecoveryRequired
	}
	return nil
}

func (l *installedLifetime) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.running {
		return ErrRecoveryRequired
	}
	ok := l.live()
	l.stopForward()
	l.cancel()
	<-l.done
	if !ok {
		return ErrRecoveryRequired
	}
	return nil
}
