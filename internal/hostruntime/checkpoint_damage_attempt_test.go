package hostruntime

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

type damageDrainProbe struct {
	calls   int
	failure error
}

func (p *damageDrainProbe) stopOwnedProcess() error { p.calls++; return p.failure }

// Shutdown must wait even when the child becomes known only after
// cancellation. One uncertain child keeps every ownership lock held.
func TestDamageAttemptFleetDrain(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	open := func() *os.File {
		f, err := os.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	a, b := &damageAttempt{lock: open()}, &damageAttempt{lock: open()}
	f := &PersistentFleet{ctx: ctx, cancel: cancel, lock: open(), identityLock: open(), runtimeLock: open(), damageAttempts: map[string]*damageAttempt{"a": a, "b": b}}
	locks := []*os.File{a.lock, b.lock, f.lock, f.identityLock, f.runtimeLock}
	f.mu.Lock()
	call, done, err := f.beginRecoveryObservationLocked(ctx, "source")
	f.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	closed := make(chan error, 1)
	go func() { closed <- f.Close() }()
	select {
	case <-call.Done():
	case <-time.After(5 * time.Second):
		done()
		t.Fatal("close did not cancel launch")
	}
	failure := errors.New("child still running")
	first, second := &damageDrainProbe{}, &damageDrainProbe{failure: failure}
	a.child, b.child = first, second
	done()
	select {
	case err = <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("close did not drain")
	}
	if !errors.Is(err, failure) || !errors.Is(err, ErrRecoveryRequired) || first.calls != 1 || second.calls != 1 || len(f.damageAttempts) != 2 {
		t.Fatalf("first close %v, stops %d %d", err, first.calls, second.calls)
	}
	for _, lock := range locks {
		if _, e := lock.Stat(); e != nil {
			t.Fatal("released lock on uncertain shutdown", e)
		}
	}
	second.failure = nil
	for range 2 {
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if first.calls != 1 || second.calls != 2 || len(f.damageAttempts) != 0 {
		t.Fatal("retry repeated a successful fence or retained an attempt")
	}
	for _, lock := range locks {
		if _, e := lock.Stat(); !errors.Is(e, os.ErrClosed) {
			t.Fatal("lock remained open", e)
		}
	}
}
