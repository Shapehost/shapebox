package serviceinstall

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestInstalledLifetime(t *testing.T) {
	if os.Geteuid() != 0 || os.Getuid() != 0 {
		t.Skip("requires root supervisor credentials")
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	for _, name := range []string{
		"one_shot", "lost_before", "lost_blocked", "callback_loss", "short_owner",
		"owner_cancel", "forward_expiry", "scope_mismatch", "missing_notification",
	} {
		t.Run(name, func(t *testing.T) {
			forward := time.Now().Add(10 * time.Second)
			if name == "forward_expiry" {
				forward = time.Now().Add(time.Second)
			}
			scope := upgradeLaunchScope{forward: forward, until: forward.Add(upgradeCleanupGrace), reviewed: hash(nil), boot: boot}
			deadline := scope.until.Add(time.Minute)
			if name == "short_owner" {
				deadline = scope.until.Add(-time.Second)
			}
			owner, cancel := context.WithDeadline(t.Context(), deadline)
			defer cancel()
			lost := make(chan struct{})
			var fail atomic.Bool
			if name == "missing_notification" {
				lost = nil
			}
			grant := newUpgradeLaunchGrant(scope, lost, func(step context.Context) error {
				if fail.Load() {
					return ErrRecoveryRequired
				}
				return step.Err()
			})
			switch name {
			case "lost_before":
				close(lost)
			case "scope_mismatch":
				scope.reviewed = hash([]byte("another plan"))
			}
			refuse := func() {
				t.Helper()
				if other, err := newInstalledLifetime(owner, scope, grant); err != ErrRecoveryRequired || other != nil {
					t.Fatal("accepted invalid or reused launch grant", err)
				}
			}
			switch name {
			case "lost_before", "short_owner", "scope_mismatch", "missing_notification":
				refuse()
				return
			}
			life, err := newInstalledLifetime(owner, scope, grant)
			journalOK(t, err)
			if end, ok := life.ctx.Deadline(); !ok || !end.Equal(scope.until) {
				t.Fatal("wrong child lifetime")
			}
			if end, ok := life.forward.Deadline(); !ok || !end.Equal(scope.forward) {
				t.Fatal("wrong forward deadline")
			}
			parent, child, err := newUpgradeSupervisor(life.ctx, scope.reviewed, scope.boot)
			journalOK(t, err)
			defer parent.Close()
			defer child.Close()
			journalOK(t, life.intact(life.forward))
			wait := func(done <-chan struct{}) {
				t.Helper()
				select {
				case <-done:
				case <-time.After(3 * time.Second):
					t.Fatal("lifetime transition did not reach blocked work")
				}
			}
			switch name {
			case "one_shot":
				refuse()
				journalOK(t, life.intact(life.forward))
				journalOK(t, life.Close())
				refuse()
			case "forward_expiry":
				wait(life.forward.Done())
				if life.forward.Err() != context.DeadlineExceeded || life.intact(life.forward) == nil || life.ctx.Err() != nil {
					t.Fatal("forward deadline lost the cleanup interval or allowed more work")
				}
				select {
				case <-parent.done:
					t.Fatal("revoked supervisor before cleanup")
				default:
				}
				journalOK(t, life.Close())
			default:
				switch name {
				case "lost_blocked":
					// No polling of intact and no explicit Close may be necessary
					// to revoke the supervisor while the installer is blocked.
					close(lost)
				case "owner_cancel":
					cancel()
				case "callback_loss":
					fail.Store(true)
					if life.intact(life.forward) != ErrRecoveryRequired {
						t.Fatal("ignored failed owner check")
					}
					fail.Store(false)
				}
				wait(parent.done)
				if life.intact(t.Context()) == nil || life.Close() != ErrRecoveryRequired {
					t.Fatal("recovered grant revived a revoked lifetime")
				}
			}
			wait(parent.done)
			if life.ctx.Err() == nil || life.forward.Err() == nil || life.intact(t.Context()) == nil || life.Close() != ErrRecoveryRequired {
				t.Fatal("retirement left authority live or allowed a second close")
			}
		})
	}
}

// Test the handoff after boot verification using a signed fixture with
// a synthetic host identity. Real revocation uses TestInstalledParent.
func TestInstalledObservationLifetime(t *testing.T) {
	reviewed, plan, observation, deadline := launchScopeFixture(t, false)
	scope, err := installedLaunchScope(reviewed, plan, observation, deadline)
	journalOK(t, err)
	owner, cancel := context.WithDeadline(t.Context(), scope.until)
	defer cancel()
	step, stop := context.WithDeadline(owner, scope.forward)
	defer stop()
	lost := make(chan struct{})
	checks := 0
	l := &installedLifetime{ctx: owner, forward: step, scope: scope, lost: lost, cancel: cancel, check: func(context.Context) error { checks++; return nil }}
	var detached *installedLifetime
	if detached.acceptsObservation(step, reviewed, plan, observation) || l.acceptsObservation(owner, reviewed, plan, observation) {
		t.Fatal("accepted detached observer")
	}
	var e upgradePlanEvidence
	journalOK(t, decode([]byte(observation), &e))
	e.Host.ObservedAt = e.Host.ObservedAt.Add(-time.Second)
	if l.acceptsObservation(step, reviewed, plan, string(upgradeJSON(t, e))) || checks != 0 {
		t.Fatal("changed observation reached grant")
	}
	if !l.acceptsObservation(step, reviewed, plan, observation) || checks != 1 {
		t.Fatal("matching observer refused")
	}
	called := 0
	ready := func(context.Context) error { called++; close(lost); return nil }
	if l.guard(step, ready) == nil || called != 1 || owner.Err() == nil {
		t.Fatal("ready survived lost service grant")
	}
	if l.guard(step, ready) == nil || called != 1 {
		t.Fatal("revived retired observer")
	}
}

func TestUpgradeLaunchGrant(t *testing.T) {
	if os.Geteuid() != 0 || os.Getuid() != 0 {
		t.Skip("requires root supervisor credentials")
	}
	boot, err := smallText("/proc/sys/kernel/random/boot_id")
	journalOK(t, err)
	for _, name := range []string{"copies", "concurrent", "substitution", "refusal", "zero"} {
		t.Run(name, func(t *testing.T) {
			forward := time.Now().Add(20 * time.Second)
			scope := upgradeLaunchScope{forward: forward, until: forward.Add(upgradeCleanupGrace), reviewed: hash(nil), boot: boot}
			owner, cancel := context.WithDeadline(t.Context(), scope.until)
			defer cancel()
			lost := make(chan struct{})
			var checks atomic.Int32
			grant := newUpgradeLaunchGrant(scope, lost, func(ctx context.Context) error {
				if checks.Add(1) == 1 && name == "refusal" {
					return ErrRecoveryRequired
				}
				return ctx.Err()
			})
			alias := *grant
			refuse := func(request upgradeLaunchScope, g *upgradeLaunchGrant) {
				t.Helper()
				if l, err := newInstalledLifetime(owner, request, g); err != ErrRecoveryRequired || l != nil {
					t.Fatal("admitted invalid or reused grant", err)
				}
			}
			switch name {
			case "zero":
				refuse(scope, nil)
				refuse(scope, &upgradeLaunchGrant{})
				refuse(scope, newUpgradeLaunchGrant(scope, lost, nil))
				if checks.Load() != 0 {
					t.Fatal("invalid grant reached owner")
				}
				return
			case "refusal":
				refuse(scope, &alias)
				refuse(scope, grant)
				if checks.Load() != 1 {
					t.Fatal("retried refused grant")
				}
				return
			case "substitution":
				other := scope
				other.units[0] = "foreign.service"
				refuse(other, &alias)
				other = scope
				other.dataDir = "/another-installation"
				refuse(other, grant)
				if checks.Load() != 0 {
					t.Fatal("substituted scope reached owner")
				}
			case "concurrent":
				const count = 16
				type result struct {
					life *installedLifetime
					err  error
				}
				start := make(chan struct{})
				results := make(chan result, count)
				for range count {
					go func(g upgradeLaunchGrant) {
						<-start
						l, err := newInstalledLifetime(owner, scope, &g)
						results <- result{l, err}
					}(*grant)
				}
				close(start)
				admitted := 0
				for range count {
					r := <-results
					if r.life == nil {
						if r.err != ErrRecoveryRequired {
							t.Error("unexpected refusal", r.err)
						}
						continue
					}
					admitted++
					if r.err != nil || r.life.Close() != nil {
						t.Error("failed winning lifetime", r.err)
					}
				}
				if admitted != 1 || checks.Load() != 1 {
					t.Fatal("expected a single owner check and lifetime", admitted, checks.Load())
				}
				refuse(scope, grant)
				return
			}
			l, err := newInstalledLifetime(owner, scope, &alias)
			journalOK(t, err)
			refuse(scope, grant)
			if name == "substitution" {
				// Reassign the caller's variables and original grant after
				// admission. The first loss signal must still revoke the child.
				old := lost
				lost = make(chan struct{})
				*grant = *newUpgradeLaunchGrant(scope, lost, func(context.Context) error {
					t.Fatal("used replacement check")
					return nil
				})
				journalOK(t, l.intact(l.forward))
				if checks.Load() != 2 {
					t.Fatal("did not preserve the owner check")
				}
				close(old)
				select {
				case <-l.ctx.Done():
				case <-time.After(3 * time.Second):
					t.Fatal("lost original revocation signal")
				}
				if l.Close() != ErrRecoveryRequired {
					t.Fatal("retired revoked grant successfully")
				}
				return
			}
			journalOK(t, l.Close())
			after := *grant
			refuse(scope, &after)
			if checks.Load() != 1 {
				t.Fatal("copy invoked owner again")
			}
		})
	}
}
